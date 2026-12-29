"""LLM providers behind one small interface.

THE SEAM
--------
Everything else in SAGE depends on the LLMProvider protocol, never on a
vendor SDK. Adding a local model later (Ollama, llama.cpp) means writing one
new class in this file. Nothing in the pipeline, the CLI or the tests
changes.

That is worth doing now rather than later, because retrofitting a seam into
code that imported `anthropic` in six places is a refactor, while writing
one today costs about twenty lines.

WHY THE LLM IS AN OPTIONAL DEPENDENCY
-------------------------------------
`pip install -e .` gives you the full deterministic pipeline with only
defusedxml. The SDK arrives via `pip install -e ".[llm]"`.

That is not packaging fussiness -- it enforces the architecture. If the core
could not run without the model, the model would be load-bearing, and the
whole design principle says it must not be.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any, Protocol


class LLMProvider(Protocol):
    """The entire contract: text in, text out.

    A Protocol is structural typing -- any class with a matching `name` and
    `complete()` satisfies it, with no inheritance and no registration.
    Note what is absent: no tools, no function calling, no database handle,
    no shell. The model cannot act, only describe. That is OWASP LLM08
    (excessive agency) answered by the type signature itself.
    """

    name: str

    def complete(self, system: str, user: str) -> str:
        """Return the model's text response."""
        ...


class LLMUnavailableError(RuntimeError):
    """Raised when a provider cannot be constructed -- missing SDK, missing
    key. Always a configuration problem, never a bug, so the CLI turns it
    into a one-line message rather than a traceback."""


class AnthropicProvider:
    """Claude via the official SDK. Install with: pip install -e '.[llm]'"""

    name = "anthropic"
    DEFAULT_MODEL = "claude-sonnet-5-6"

    def __init__(self, model: str | None = None, max_tokens: int = 1024):
        try:
            # Imported lazily, inside __init__ rather than at module scope,
            # so `import sagesec.llm` works even without the SDK installed.
            # The core tool must never fail to start because an optional
            # dependency is absent.
            import anthropic
        except ImportError as exc:
            raise LLMUnavailableError(
                "anthropic SDK not installed; run: pip install -e '.[llm]'"
            ) from exc

        if not os.environ.get("ANTHROPIC_API_KEY"):
            raise LLMUnavailableError("ANTHROPIC_API_KEY is not set")

        self._client = anthropic.Anthropic()
        self.model = model or os.environ.get("SAGE_MODEL", self.DEFAULT_MODEL)
        self.max_tokens = max_tokens

    def complete(self, system: str, user: str) -> str:
        response = self._client.messages.create(
            model=self.model,
            max_tokens=self.max_tokens,
            # temperature=0 for the most repeatable output the model can
            # give. Explanations of the same finding should not drift between
            # runs, and the hallucination metric is only comparable across
            # prompt versions if sampling is held constant.
            temperature=0,
            # The separation that matters: instructions go in `system`, scan
            # data goes in `messages`. See prompts.py.
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        return "".join(block.text for block in response.content if block.type == "text")


class OllamaProvider:
    """A model running locally via Ollama. No API key, no cost, no network.

    WHY THIS CLASS EXISTS
    ---------------------
    Three practical reasons and one architectural one:

      * Free. A portfolio project you poke at for months should not meter.
      * Your lab bridge has no internet, so a cloud API cannot work there.
      * Scan data never leaves your machine (OWASP LLM06).
      * It proves the seam. Until a second provider exists, "swappable" is a
        claim; afterwards it is a demonstrated fact.

    HONEST TRADEOFF
    ---------------
    A 7-8B local model follows "respond with only JSON" less reliably than a
    frontier model. For this project that is a feature: the validator will
    actually reject things, the fallback path will actually run, and
    explanation_metrics.jsonl will contain real failures. A hallucination
    metric that never fires proves nothing.

    Uses urllib from the standard library, so unlike AnthropicProvider this
    provider needs no extra install at all.

    Setup:
        brew install ollama        (or: curl -fsSL https://ollama.com/install.sh | sh)
        ollama serve               (runs in the background)
        ollama pull llama3.1:8b
        export SAGE_LLM_PROVIDER=ollama
    """

    name = "ollama"
    DEFAULT_HOST = "http://localhost:11434"
    DEFAULT_MODEL = "llama3.1:8b"

    def __init__(self, model: str | None = None, host: str | None = None,
                 force_json: bool = True, timeout: int = 120,
                 fetch: Callable[[str, bytes], dict[str, Any]] | None = None):
        self.model = model or os.environ.get("SAGE_OLLAMA_MODEL", self.DEFAULT_MODEL)
        self.host = (host or os.environ.get("SAGE_OLLAMA_HOST", self.DEFAULT_HOST)).rstrip("/")
        # Ollama can constrain output to valid JSON at the sampling level.
        # On by default because small models otherwise fail the parse check
        # constantly. Set force_json=False to watch the fallback path run.
        self.force_json = force_json
        self.timeout = timeout
        self._fetch = fetch or self._post

    def _post(self, url: str, body: bytes) -> dict[str, Any]:
        req = urllib.request.Request(
            url, data=body, headers={"Content-Type": "application/json"}
        )
        # Local host by construction; not a user-supplied URL.
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def complete(self, system: str, user: str) -> str:
        payload: dict[str, Any] = {
            "model": self.model,
            # Same system/user split as the cloud provider. The isolation in
            # prompts.py is provider-independent by design.
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "stream": False,
            "options": {"temperature": 0},
        }
        if self.force_json:
            payload["format"] = "json"

        try:
            data = self._fetch(f"{self.host}/api/chat", json.dumps(payload).encode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise LLMUnavailableError(
                    f"Ollama has no model named {self.model!r}; run: ollama pull {self.model}"
                ) from exc
            raise LLMUnavailableError(f"Ollama returned HTTP {exc.code}") from exc
        except urllib.error.URLError as exc:
            raise LLMUnavailableError(
                f"could not reach Ollama at {self.host} ({exc.reason}); "
                f"is `ollama serve` running?"
            ) from exc

        return data.get("message", {}).get("content", "")


class FakeProvider:
    """Scripted responses for tests and offline demos.

    Records every (system, user) pair it receives, which is how the prompt
    injection tests assert on exactly what the model was shown. Without
    this, "we isolate the data properly" would be a claim rather than a
    test.
    """

    name = "fake"

    def __init__(self, responses: list[str] | Callable[[str, str], str]):
        self._responses = responses
        self.calls: list[tuple[str, str]] = []

    def complete(self, system: str, user: str) -> str:
        self.calls.append((system, user))
        if callable(self._responses):
            return self._responses(system, user)
        # Clamp to the last response so a retry past the end of the script
        # repeats it rather than raising IndexError.
        index = min(len(self.calls) - 1, len(self._responses) - 1)
        return self._responses[index]


def provider_from_env() -> LLMProvider:
    """Pick a provider from SAGE_LLM_PROVIDER. One line to extend."""
    choice = os.environ.get("SAGE_LLM_PROVIDER", "anthropic").lower()
    if choice == "anthropic":
        return AnthropicProvider()
    if choice == "ollama":
        return OllamaProvider()
    raise LLMUnavailableError(
        f"unknown SAGE_LLM_PROVIDER {choice!r}; expected 'anthropic' or 'ollama'"
    )
