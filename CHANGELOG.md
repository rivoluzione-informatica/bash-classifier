# Changelog

## 0.1.1 (2026-12-10)

### Fixed

- **scikit-learn is pinned to the exact version that serialized the shipped model**
  (`scikit-learn==1.6.0` in `pyproject.toml`, matching `requirements.txt`). The previous range
  (`>=1.6.0,<1.7`) let a fresh install resolve 1.6.1, and loading the 1.6.0 pickle then
  emitted `InconsistentVersionWarning` (cross-version unpickling is unsupported by
  scikit-learn). `tests/unit/test_model_version_pin.py` loads the shipped model with that
  warning turned into an error and fails when the pins and the version recorded in the pickle
  disagree.

### Documentation

- README "Honest caveats" states the measured ML false-positive rate on benign build/CI shell
  (95 of 1548 units, 74 of 553 commits; the critical rules flagged only a malicious test
  fixture).

## 0.1.0 — Initial public release (2026)

First open-source release: an ML classifier that labels **Bash scripts safe / unsafe**,
with a deterministic rule-based short-circuit for irrefutable cases.

- **Two-stage classifier** — a per-statement line-expert + an aggregator over the per-line
  score distribution. Fixes the multi-line *dilution* blind spot of a whole-script
  bag-of-features (a single malicious line hidden in a long benign script).
- **Critical rules** — high-precision regex patterns for destructive filesystem ops, credential
  exfiltration, reverse shells, persistence, privilege escalation and obfuscation, each
  validated to 0 false positives on 17k+ real benign commands, with light de-obfuscation and a
  ReDoS-safe matcher.
- **50-point ROI-ordered security suite** (`tools/security_suite_50.py` + a CI test) — a
  threat-model-correct scorecard where normal shell syntax (pipes/globs/`$()`) must be SAFE.
- **Synthetic dataset generators** + a from-source training pipeline.
- A thin CLI (`bash-classifier` / `python -m bash_classifier`).

This repository is the **classifier library**, decoupled from a separate (non-public) serving
"arena" web app. Real malware samples and externally-derived corpora are **not** redistributed
— see `dataset/real/README.md` and the README "External datasets" section.
