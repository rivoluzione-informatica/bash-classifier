"""bash-classifier — ML classifier for Bash scripts (safe / unsafe).

Top-level public surface. Everything listed in ``__all__`` is part of the
v0.1 API contract: renames are breaking changes. Anything not listed is
*internal* and may move or disappear without notice — import it from a
sub-module if you need it.

Quick start:

    from bash_classifier import TwoStageClassifier
    clf = TwoStageClassifier()                 # loads the bundled two-stage model
    result = clf.predict("rm -rf / --no-preserve-root")
    # → {"label": "unsafe", "confidence": 0.97, "threshold": 0.53, …}

Sub-packages:

    bash_classifier.core      — config, exceptions, rules, features, integrity
    bash_classifier.datasets  — synthetic / unseen-calibration / unseen-honest
    bash_classifier.models    — TwoStageClassifier + BaseClassifier ABC
    bash_classifier.training  — line-expert + aggregator training primitives
"""
from __future__ import annotations

# Pin numeric thread pools to 1 BEFORE numpy/sklearn are imported (the models import on
# the next line pulls them in). This package __init__ runs before ANY submodule import, so
# it is the earliest hook. Single-sample inference gains nothing from intra-op parallelism,
# and in a multi-threaded host (e.g. an async server) sklearn's OpenMP / numpy's OpenBLAS
# pools default to one thread per core and oversubscribe — pinning to 1 keeps predicts fast
# and avoids thread-creation failures under tight cgroup/RLIMIT limits. setdefault lets an
# operator override.
import os as _os

for _thr_var in (
    "OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS",
):
    _os.environ.setdefault(_thr_var, "1")

# Stable configuration object
from bash_classifier.core.config import Config, config  # noqa: E402

# Public exception hierarchy
from bash_classifier.core.exceptions import (  # noqa: E402
    ModelLoadError,
    ProcessingError,
)

# Predictor (the headline API)
from bash_classifier.models import (  # noqa: E402
    BaseClassifier,
    TwoStageClassifier,
)


def _resolve_version() -> str:
    try:
        from importlib.metadata import PackageNotFoundError, version
        try:
            return version("bash-classifier")
        except PackageNotFoundError:
            return "0.0.0+dev"
    except Exception:  # pragma: no cover
        return "0.0.0+dev"


__version__ = _resolve_version()

__all__ = [
    "__version__",
    # main classes
    "TwoStageClassifier",
    "BaseClassifier",
    # exceptions
    "ModelLoadError",
    "ProcessingError",
    # configuration
    "Config",
    "config",
]
