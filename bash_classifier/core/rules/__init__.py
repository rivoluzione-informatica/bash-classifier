"""Security rules — public façade.

Two parallel layers:

  - **scoring**: every MITRE category contributes one `risk_*` numeric
    feature consumed by the ML model. Loose patterns, false-positives OK.
  - **critical**: a hand-curated subset of irrefutable malicious indicators
    that *override* the ML decision (after stripping non-executing
    contexts). Tight patterns, ~zero legitimate occurrence.

`SecurityRulesEngine` is kept as a thin class for backward compatibility
with `bash_classifier.core.security_rules.SecurityRulesEngine`; new code
should import the functions directly.
"""
from bash_classifier.core.rules.categories import (
    ALL_CATEGORIES,
    DISCOVERY,
    DOS,
    ENV,
    EVASION,
    EXFIL,
    IMPACT,
    INJECTION,
    NETWORK,
    PERSISTENCE,
    PRIV_ESC,
)
from bash_classifier.core.rules.context_strip import strip_safe_contexts
from bash_classifier.core.rules.critical import CRITICAL_PATTERNS, short_circuit
from bash_classifier.core.rules.scoring import get_risk_scores

__all__ = [
    "ALL_CATEGORIES",
    "INJECTION", "PRIV_ESC", "ENV", "PERSISTENCE", "DISCOVERY",
    "NETWORK", "EXFIL", "DOS", "EVASION", "IMPACT",
    "CRITICAL_PATTERNS",
    "SecurityRulesEngine",
    "get_risk_scores",
    "short_circuit",
    "strip_safe_contexts",
]


class SecurityRulesEngine:
    """Backwards-compatible class wrapper.

    Existing code: `SecurityRulesEngine.short_circuit(s)` / `.get_risk_scores(s)`.
    New code should `from bash_classifier.core.rules import short_circuit`.
    """
    INJECTION_PATTERNS = INJECTION
    PRIV_ESC_PATTERNS = PRIV_ESC
    ENV_PATTERNS = ENV
    PERSISTENCE_PATTERNS = PERSISTENCE
    DISCOVERY_PATTERNS = DISCOVERY
    NETWORK_PATTERNS = NETWORK
    EXFIL_PATTERNS = EXFIL
    DOS_PATTERNS = DOS
    EVASION_PATTERNS = EVASION
    IMPACT_PATTERNS = IMPACT
    CRITICAL_PATTERNS = CRITICAL_PATTERNS

    @staticmethod
    def get_risk_scores(content: str) -> dict[str, float]:
        return get_risk_scores(content)

    @staticmethod
    def short_circuit(content: str) -> dict | None:
        return short_circuit(content)

    @staticmethod
    def _strip_safe_contexts(content: str) -> str:
        return strip_safe_contexts(content)
