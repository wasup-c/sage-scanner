"""The explanation layer. Receives verified facts, produces plain language.

Nothing in this package decides what is vulnerable or how risky it is. By
the time code in here runs, analysis.py has already produced a complete
FindingAnalysis with every fact and every risk decision settled.

Importing this package does NOT require the Anthropic SDK -- the import is
deferred into AnthropicProvider.__init__, so the core tool runs without it.
"""

from .explainer import Explanation, ExplanationRejected, explain
from .providers import (
    AnthropicProvider,
    FakeProvider,
    LLMProvider,
    LLMUnavailableError,
    OllamaProvider,
    provider_from_env,
)

__all__ = [
    "AnthropicProvider",
    "Explanation",
    "ExplanationRejected",
    "FakeProvider",
    "LLMProvider",
    "LLMUnavailableError",
    "OllamaProvider",
    "explain",
    "provider_from_env",
]
