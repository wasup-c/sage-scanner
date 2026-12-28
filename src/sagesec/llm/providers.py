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

import os
from collections.abc import Callable
from typing import Protocol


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
    raise LLMUnavailableError(f"unknown SAGE_LLM_PROVIDER {choice!r}")
