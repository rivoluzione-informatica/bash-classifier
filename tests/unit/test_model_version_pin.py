"""The shipped model pickle, the installed scikit-learn and the declared pins agree.

scikit-learn does not support unpickling an estimator with a different version than the
one that pickled it: it emits InconsistentVersionWarning and the results may be wrong.
The dependency is therefore pinned to the exact version the bundled model was serialized
with, in every place that declares it.
"""
import re
import warnings
from pathlib import Path

import sklearn
from sklearn.exceptions import InconsistentVersionWarning

from bash_classifier.models.two_stage import load_two_stage_bundle

ROOT = Path(__file__).resolve().parents[2]
DECLARATIONS = ("pyproject.toml", "requirements.txt")
_SKLEARN_REQ = re.compile(r"^\s*\"?scikit-learn\b([^\"\n#]*)", re.MULTILINE)
_EXACT = re.compile(r"^\s*==\s*([0-9][0-9A-Za-z.]*)\s*$")


def _declared_pins() -> dict[str, list[str]]:
    """Every scikit-learn requirement specifier per declaring file."""
    return {name: [m.strip() for m in _SKLEARN_REQ.findall((ROOT / name).read_text())]
            for name in DECLARATIONS}


def _exact_pin() -> str:
    versions = set()
    for name, specs in _declared_pins().items():
        assert len(specs) == 1, f"{name}: expected one scikit-learn requirement, got {specs}"
        m = _EXACT.match(specs[0])
        assert m, f"{name}: scikit-learn must be pinned exactly (==X.Y.Z), got {specs[0]!r}"
        versions.add(m.group(1))
    assert len(versions) == 1, f"scikit-learn pins disagree across {DECLARATIONS}: {versions}"
    return versions.pop()


def _recorded_version() -> str:
    """Version the shipped pickle was serialized with. scikit-learn names it in the
    InconsistentVersionWarning when it differs from the installed one; with no warning the
    pickle was written by the installed version."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        load_two_stage_bundle(enforce_integrity=True)   # SHA-256 checked before unpickling
    recorded = {str(w.message.original_sklearn_version) for w in caught
                if issubclass(w.category, InconsistentVersionWarning)}
    assert len(recorded) <= 1, f"bundle mixes estimators from several versions: {recorded}"
    return recorded.pop() if recorded else sklearn.__version__


def test_sklearn_is_pinned_exactly_and_identically():
    _exact_pin()


def test_shipped_model_loads_without_version_warning():
    with warnings.catch_warnings():
        warnings.simplefilter("error", InconsistentVersionWarning)
        bundle = load_two_stage_bundle(enforce_integrity=True)
    assert {"line_expert", "aggregator", "threshold"} <= bundle.keys()


def test_pin_matches_version_recorded_in_model():
    assert _recorded_version() == _exact_pin()
