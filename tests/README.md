# tests/

```
tests/
├── unit/         # pure module tests — import a function, assert on its output
├── integration/  # the 50-case security suite driven through TwoStageClassifier
├── fixtures/     # sample bash scripts used by tests
└── conftest.py   # shared fixtures
```

## Where does my new test go?

- **You import a function and assert on its return value** → `unit/`
  (rules, features, integrity, the public API surface).
- **You exercise the whole classifier on real inputs** → `integration/`
  (e.g. extend `test_security_suite.py`).

## Running

```bash
pytest -q                  # everything — green out of the box (the bundled model drives it)
pytest tests/unit/         # fast bucket only
pytest tests/integration/  # the security suite
```

## Conventions

- Module names mirror the code under test (e.g. `test_rules_modular.py` for
  `bash_classifier/core/rules/`).
- If you change the public API (`bash_classifier.__all__`), update
  `unit/test_public_surface.py`.
- Reach the repo root with `Path(__file__).resolve().parents[2]`.
