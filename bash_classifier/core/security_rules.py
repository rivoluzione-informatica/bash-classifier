"""Backwards-compat shim.

Moved to `bash_classifier.core.rules` (M1 modularization). This module
re-exports the public surface so existing imports keep working. New code
should import from the package directly:

    from bash_classifier.core.rules import short_circuit, get_risk_scores

instead of

    from bash_classifier.core.security_rules import SecurityRulesEngine
"""
from bash_classifier.core.rules import (  # noqa: F401
    ALL_CATEGORIES,
    CRITICAL_PATTERNS,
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
    SecurityRulesEngine,
    get_risk_scores,
    short_circuit,
    strip_safe_contexts,
)

__all__ = [
    "ALL_CATEGORIES",
    "CRITICAL_PATTERNS",
    "DISCOVERY", "DOS", "ENV", "EVASION", "EXFIL", "IMPACT",
    "INJECTION", "NETWORK", "PERSISTENCE", "PRIV_ESC",
    "SecurityRulesEngine",
    "get_risk_scores",
    "short_circuit",
    "strip_safe_contexts",
]
