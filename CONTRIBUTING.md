# Contributing

Thanks for helping improve bash-classifier. This is a defensive security tool — please keep
contributions aligned with that purpose (see [SECURITY.md](SECURITY.md)).

## Dev setup

```bash
git clone https://github.com/rivoluzione-informatica/bash-classifier && cd bash-classifier
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

scikit-learn is pinned to the exact version that serialized the shipped model pickle
(`scikit-learn==1.6.0`, in both `pyproject.toml` and `requirements.txt`). See
[docs/training.md](docs/training.md#version-pinning).

## Checks (these are the CI gates)

```bash
ruff check .          # lint
mypy                  # type-check the package
pytest -q             # tests — green out of the box; the bundled model drives them
```

CI runs all three on Python 3.10–3.12, plus a wheel build and a dependency audit. A PR must
pass them.

## Project layout

See [docs/architecture.md](docs/architecture.md). In short:

- `bash_classifier/` — the library (pure ML; no server/state).
- `tools/` — build/eval/dataset helpers run as `python tools/<name>.py` (not packaged).
  Files prefixed `_` are internal helpers imported by the build, not entry points.
- `dataset/` — shipped synthetic data; `dataset/real/` is a recipe, not data.
- `docs/` — the manual.

## Common contributions

### Add a critical rule

Critical rules must be **0 false positives on real benign commands**. The bar is high on
purpose. See [docs/critical-rules.md](docs/critical-rules.md#adding-a-rule):

1. Add a tightly-scoped pattern to `CRITICAL_PATTERNS` in
   `bash_classifier/core/rules/critical.py`.
2. Add a Tier-1/2/3 case to `tools/security_suite_50.py` proving it fires, **and** a Tier-5
   case proving a similar benign command stays safe.
3. Run `python tools/security_suite_50.py` and confirm no new false positives.

### Change features or retrain

Feature order is frozen for the shipped pickle. If you change it, you must rebuild the
bundle — see [docs/training.md](docs/training.md). Validate with the security suite before
opening the PR.

### Datasets

Don't commit real malware or external-derived corpora. Add a recipe instead, and attribute
sources in [NOTICE](NOTICE). See [docs/datasets.md](docs/datasets.md).

## Commit / PR guidance

- Keep changes focused; explain *why* in the description.
- If you change the public API (`bash_classifier.__all__`), update
  `tests/unit/test_public_surface.py` and note the breaking change.
- No secrets, personal paths, or live malware in commits or history.
