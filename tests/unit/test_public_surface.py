"""Freeze the v0.1 public API surface.

Anything listed in __all__ at the top-level or a sub-package becomes part
of the contract. If you intentionally rename / remove one of these, you
also update this test AND bump the version.

These tests do *not* care about implementation — they only verify the
import path resolves and the symbol is the expected kind.
"""
import inspect


# ---- bash_classifier (top-level) ----------------------------------------
def test_toplevel_version_is_str():
    import bash_classifier as bc
    assert isinstance(bc.__version__, str)
    assert "." in bc.__version__  # e.g. "0.1.0"


def test_toplevel_all_resolves():
    import bash_classifier as bc
    for name in bc.__all__:
        assert hasattr(bc, name), f"top-level __all__ promises {name!r} but it isn't there"


def test_toplevel_headline_class():
    from bash_classifier import BaseClassifier, TwoStageClassifier
    assert inspect.isclass(TwoStageClassifier)
    assert issubclass(TwoStageClassifier, BaseClassifier)


def test_toplevel_exceptions_are_exceptions():
    from bash_classifier import ModelLoadError, ProcessingError
    for exc in (ModelLoadError, ProcessingError):
        assert inspect.isclass(exc)
        assert issubclass(exc, Exception)


def test_toplevel_config_is_dataclass_instance():
    from bash_classifier import Config, config
    assert isinstance(config, Config)


# ---- bash_classifier.core -----------------------------------------------
def test_core_all_resolves():
    import bash_classifier.core as core
    for name in core.__all__:
        assert hasattr(core, name)


def test_core_short_circuit_callable():
    from bash_classifier.core import short_circuit
    assert callable(short_circuit)
    assert short_circuit(":(){ :|:& };:") is not None


def test_core_config_not_shadowed_by_init_export():
    """`bash_classifier.core.config` must remain the SUBMODULE; importing
    the config instance at the package level would shadow it and break
    `import bash_classifier.core.config`."""
    import importlib

    import bash_classifier.core.config as cfg_mod
    assert cfg_mod.__class__.__name__ == "module"
    importlib.reload(cfg_mod)  # must not raise


def test_core_logger_module_not_shadowed():
    """Same shadowing concern for the logger sub-module."""
    import importlib

    import bash_classifier.core.logger as log_mod
    assert log_mod.__class__.__name__ == "module"
    importlib.reload(log_mod)


# ---- sub-packages -------------------------------------------------------
def test_models_surface():
    import bash_classifier.models as m
    for name in ("BaseClassifier", "TwoStageClassifier", "load_two_stage_bundle"):
        assert hasattr(m, name)


def test_training_surface():
    import bash_classifier.training as t
    for name in ("SEED", "STRUCT_NAMES"):
        assert hasattr(t, name)


def test_datasets_surface():
    import bash_classifier.datasets as d
    for name in ("synthetic", "unseen_calibration", "unseen_honest"):
        assert hasattr(d, name)
