"""Core building blocks — exceptions, security rules, features, integrity.

Public re-exports here are the v0.1 contract. New code should prefer
the sub-packages directly (``bash_classifier.core.rules``,
``bash_classifier.core.features``) for granular imports.

Note: ``config`` (the Config instance) and ``logger`` are intentionally NOT
re-exported at this level because their names collide with the submodules
``bash_classifier.core.config`` and ``bash_classifier.core.logger``.
Import them via their explicit module path:

    from bash_classifier.core.config import config, Config
    from bash_classifier.core.logger import logger

Or pull them from the top-level package (which has no name collision):

    from bash_classifier import config, Config
"""
from __future__ import annotations

from bash_classifier.core.exceptions import (
    ModelLoadError,
    ProcessingError,
)
from bash_classifier.core.features import (
    calculate_entropy,
    danger_text_context,
    get_structural_features,
)
from bash_classifier.core.integrity import (
    sha256_file,
    verify_against_manifest,
    write_manifest,
)
from bash_classifier.core.rules import (
    CRITICAL_PATTERNS,
    SecurityRulesEngine,
    get_risk_scores,
    short_circuit,
    strip_safe_contexts,
)

__all__ = [
    # exceptions
    "ModelLoadError", "ProcessingError",
    # features
    "calculate_entropy", "danger_text_context", "get_structural_features",
    # integrity
    "sha256_file", "verify_against_manifest", "write_manifest",
    # rules
    "CRITICAL_PATTERNS", "SecurityRulesEngine",
    "get_risk_scores", "short_circuit", "strip_safe_contexts",
]
