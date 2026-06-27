"""TwoStageClassifier — statement-level production predictor.

Why two-stage: scoring one bag-of-features over the WHOLE script lets a single
malicious line dilute away in benign context, missing real multi-line malware
(the "dilution" evasion — see docs/). Instead, a line-expert scores each
statement, then an aggregator decides over the per-line score distribution.

Inference has NO /tmp / dataset dependency: it only needs the trained bundle
{line_expert:{hgb,lr,cv,wv,tv}, aggregator, threshold}. Training (which DOES need the
corpora) lives in tools/build_two_stage_bundle.py.
"""
from __future__ import annotations

import os
import re
from typing import Any

import joblib
import numpy as np

from bash_classifier.core.exceptions import ModelLoadError, ProcessingError
from bash_classifier.core.features import get_structural_features
from bash_classifier.core.features.ast_features import AST_NAMES, ast_features
from bash_classifier.core.features.structural import comment_ratio, count_commands
from bash_classifier.core.integrity import verify_against_manifest
from bash_classifier.core.logger import logger
from bash_classifier.core.rules import short_circuit
from bash_classifier.models.base import BaseClassifier
from bash_classifier.training.ensemble import ensemble_proba
from bash_classifier.training.vectorize import build_features

_SPLIT = re.compile(r"[\n;]|&&|\|\|")
_AI = {n: i for i, n in enumerate(AST_NAMES)}
_AGG_DIM = 15
REQUIRED_LE_KEYS = frozenset({"hgb", "lr", "cv", "wv", "tv"})
REQUIRED_BUNDLE_KEYS = frozenset({"line_expert", "aggregator", "threshold"})

# The deployed bundle ships INSIDE the package (bash_classifier/data/), so the
# classifier works out of the box for both `git clone` and `pip install`. These
# resolve relative to this file (this package isn't zip-safe — it unpickles a model).
_DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
DEFAULT_BUNDLE_PATH = os.path.join(_DATA_DIR, "model_two_stage.pkl")
DEFAULT_MANIFEST_PATH = os.path.join(_DATA_DIR, "two_stage_manifest.json")


def statements(content: str) -> list[str]:
    """Split a script into executable statements (drop comments, cap at 256)."""
    return [s.strip() for s in _SPLIT.split(content)
            if s.strip() and not s.strip().startswith("#")][:256]


def _struct(texts: list[str]) -> np.ndarray:
    return np.array([get_structural_features(t, include_vocab=True, include_ast=True)
                     for t in texts], dtype=np.float32)


def line_scores(le: dict, segs: list[str]) -> np.ndarray:
    """Per-statement P(malicious) from the line-expert ensemble."""
    if not segs:
        return np.array([])
    X = build_features(segs, _struct(segs), le["cv"], le["wv"], fit=False)
    return ensemble_proba(le["hgb"], le["lr"], X, le["tv"].transform(segs))


def agg_features(le: dict, content: str) -> np.ndarray:
    """15-dim summary of the per-line score distribution + script-level signals.
    MUST match the vector the aggregator was trained on (build_two_stage_bundle)."""
    segs = statements(content)
    if not segs:
        return np.zeros(_AGG_DIM, dtype=np.float32)
    p = line_scores(le, segs)
    ps = np.sort(p)[::-1]
    rh = sum(1 for s in segs if short_circuit(s) is not None)
    af = ast_features(content)
    return np.array([
        len(segs), float(p.max()), float(p.mean()), float(ps[:3].mean()), float(p.std()),
        float((p >= 0.3).mean()), float((p >= 0.5).mean()), float((p >= 0.7).mean()),
        float((p >= 0.5).sum()), float(rh), float(len(content)), comment_ratio(content),
        float(count_commands(content)), af[_AI["ast_pipe_to_interpreter"]],
        af[_AI["ast_n_cmdsubst"]],
    ], dtype=np.float32)


def load_two_stage_bundle(
    bundle_path: str | None = None,
    manifest_path: str | None = None,
    enforce_integrity: bool | None = None,
) -> dict:
    """Verify SHA-256 against the manifest (if present), then joblib.load + validate.

    With no paths given, loads the bundle shipped inside the package
    (``bash_classifier/data/``); pass explicit paths to load a rebuilt bundle.
    """
    if bundle_path is None:
        bundle_path = DEFAULT_BUNDLE_PATH
    if manifest_path is None:
        manifest_path = DEFAULT_MANIFEST_PATH
    if enforce_integrity is None:
        from bash_classifier.core.config import config
        enforce_integrity = config.ENFORCE_MODEL_INTEGRITY
    try:
        if os.path.exists(manifest_path):
            verify_against_manifest({"model_two_stage.pkl": bundle_path},
                                    manifest_path=manifest_path, enforce=enforce_integrity)
        logger.info(f"Loading two-stage bundle from {bundle_path}")
        bundle = joblib.load(bundle_path)
        if not (isinstance(bundle, dict) and REQUIRED_BUNDLE_KEYS <= bundle.keys()):
            raise ModelLoadError(
                f"Unsupported two-stage bundle: expected keys {set(REQUIRED_BUNDLE_KEYS)}. "
                "Re-run tools/build_two_stage_bundle.py.")
        if not REQUIRED_LE_KEYS <= bundle["line_expert"].keys():
            raise ModelLoadError(f"line_expert missing keys {set(REQUIRED_LE_KEYS)}.")
        return bundle
    except ModelLoadError:
        raise
    except (FileNotFoundError, ValueError, TypeError, ImportError, KeyError) as e:
        logger.critical(f"Critical error loading two-stage bundle: {e}")
        raise ModelLoadError(f"Failed to load two-stage bundle: {e}") from e


class TwoStageClassifier(BaseClassifier):
    """Line-expert + aggregator behind the critical-rule short-circuit, exposing
    the predict(content)->dict contract."""

    def __init__(
        self,
        bundle_path: str | None = None,
        manifest_path: str | None = None,
        enforce_integrity: bool | None = None,
    ):
        self._bundle = load_two_stage_bundle(bundle_path, manifest_path, enforce_integrity)
        self._le = self._bundle["line_expert"]
        self._agg = self._bundle["aggregator"]
        self._threshold = float(self._bundle["threshold"])

    @property
    def threshold(self) -> float:
        return self._threshold

    def _aggregate_proba(self, content: str) -> float:
        feats = agg_features(self._le, content).reshape(1, -1)
        return float(self._agg.predict_proba(feats)[0, 1])

    def _compat_metrics(self, content: str) -> tuple[list[float], float]:
        """Script-level structural_features + tfidf_sum included in the result dict for
        callers that want the raw feature mass alongside the verdict."""
        struct = get_structural_features(content, include_vocab=True, include_ast=True)
        tfidf_sum = float(self._le["tv"].transform([content]).sum())
        return [float(x) for x in struct], tfidf_sum

    def predict(self, content: str) -> dict[str, Any]:
        if not isinstance(content, str):
            raise ProcessingError("Input must be a string")
        if not content.strip():
            struct, tfidf_sum = self._compat_metrics(content)
            return {"label": "safe", "confidence": 1.0, "unsafe_probability": 0.0,
                    "threshold": self._threshold, "rule_short_circuit": None,
                    "structural_features": struct, "tfidf_sum": tfidf_sum,
                    "n_statements": 0}
        try:
            short = short_circuit(content)
            p = self._aggregate_proba(content)
            if short is not None:
                unsafe_prob = max(short["confidence"], p)
                label, rule_hit = "unsafe", short
            else:
                unsafe_prob = p
                label = "unsafe" if unsafe_prob >= self._threshold else "safe"
                rule_hit = None
            confidence = unsafe_prob if label == "unsafe" else (1.0 - unsafe_prob)
            struct, tfidf_sum = self._compat_metrics(content)
            return {
                "label": label,
                "confidence": float(confidence),
                "unsafe_probability": float(unsafe_prob),
                "threshold": self._threshold,
                "rule_short_circuit": rule_hit,
                "structural_features": struct,
                "tfidf_sum": tfidf_sum,
                "n_statements": len(statements(content)),
            }
        except (ValueError, TypeError, AttributeError) as e:
            logger.error(f"Inference error: {type(e).__name__}")
            raise ProcessingError(f"Prediction failed: {type(e).__name__}") from e
