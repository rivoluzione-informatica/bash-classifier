# Documentation

Start with the [README](../README.md) for install + quick start. This folder is the
full manual.

## Guides

| Doc | What it covers |
|---|---|
| [architecture.md](architecture.md) | Package layout, the two-stage design, and **why** it exists (the dilution problem). |
| [how-it-works.md](how-it-works.md) | End-to-end inference walkthrough: split → line-expert → aggregator → threshold, plus the rule short-circuit and de-obfuscation. |
| [api.md](api.md) | Public API reference: `TwoStageClassifier`, the `predict()` contract, exceptions, config. |
| [critical-rules.md](critical-rules.md) | The deterministic rule layer — every rule category, what it matches, and the 0-FP discipline. |
| [features.md](features.md) | The feature vectors: the 29-dim structural vector, the optional vocab/AST/obfuscation blocks, and the 15-dim aggregator vector. |
| [datasets.md](datasets.md) | What ships in `dataset/`, what's built locally, and how to wire external corpora. |
| [training.md](training.md) | Rebuild/retrain the two-stage bundle and refresh the integrity manifest. |
| [evaluation.md](evaluation.md) | The 50-case security suite, scoring your own corpus, and the headline research findings. |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | Dev setup, tests, lint/type gates, and how to add a critical rule. |

## Research notes (historical lab reports)

These document findings that shaped the design. They are dated and informal:

- [real-malware-dilution-finding.md](real-malware-dilution-finding.md) — the whole-script **dilution evasion** that motivated the two-stage architecture.
- [retrain-3b-findings.md](retrain-3b-findings.md) — why adding features/data to a single whole-script model can't fix benign-complex precision.
- [draconian-taglio3-fp.md](draconian-taglio3-fp.md) — false-positive reduction via real-benign injection.
