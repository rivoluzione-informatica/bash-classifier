# Architecture

## The problem this design solves

A naive classifier scores **one bag of features over the whole script**. That fails on
multi-line input in two opposite ways:

- **Dilution (false negative).** A long benign script with one malicious line averages the
  danger away — length, comment ratio, entropy, and mean-pooled n-grams drag the score
  toward the threshold. Real multi-line malware evades this way (see
  [real-malware-dilution-finding.md](real-malware-dilution-finding.md)).
- **Benign-complex over-firing (false positive).** A lexical model memorises training
  tokens and over-fires on a novel-but-benign script (CI pipelines, dotfiles). Adding more
  features or data to a whole-script model does not fix it — the experiments in
  [retrain-3b-findings.md](retrain-3b-findings.md) show the levers are exhausted.

The fix is **architectural**: score each *statement* independently, then decide over the
*distribution* of per-line scores instead of one pooled blob.

## The two-stage pipeline

```
script ─► statements() ─► line-expert ─► per-line scores ─► aggregator ─► threshold ─► label
                  │                                                            ▲
                  └────────────► critical rules (regex) ───────────────────────┘
                                  hard short-circuit to "unsafe"
```

1. **Stage 1 — line-expert.** A `HistGradientBoosting + LogisticRegression` ensemble over
   char/word n-grams + structural + AST features scores each statement's P(malicious).
2. **Stage 2 — aggregator.** A second model reads a 15-dim summary of the per-line score
   *distribution* (max, mean, top-k mean, fractions over thresholds, rule hits, plus
   script-level structure) and outputs the script-level P(unsafe), compared to a tuned
   threshold.
3. **Critical rules.** A small set of high-precision regexes short-circuit to **unsafe**
   for irrefutable cases (`rm -rf /`, reverse shells, `curl … | sh`, …), independent of the
   ML. They run on de-obfuscated text and never gate a *safe* verdict.

See [how-it-works.md](how-it-works.md) for the step-by-step, and [features.md](features.md)
for the exact vectors.

## Package layout

```
bash_classifier/
├── __init__.py          # public API: TwoStageClassifier, BaseClassifier, exceptions, config
├── __main__.py          # CLI:  python -m bash_classifier
├── core/
│   ├── config.py        # Config (LOG_LEVEL, ENFORCE_MODEL_INTEGRITY)
│   ├── exceptions.py    # ModelLoadError, ProcessingError
│   ├── logger.py        # stderr logger
│   ├── integrity.py     # SHA-256 manifest verification
│   ├── rules/           # critical regex rules, risk scoring, context-strip, de-obfuscation
│   └── features/        # structural / context / entropy / AST / obfuscation / vocab
├── models/
│   ├── base.py          # BaseClassifier ABC (predict(content) -> dict)
│   └── two_stage.py     # TwoStageClassifier + load_two_stage_bundle
├── training/            # constants, vectorize, ensemble — line-expert training primitives
├── datasets/            # synthetic / unseen-calibration / unseen-honest generators
└── data/                # SHIPPED model: model_two_stage.pkl + two_stage_manifest.json
```

Design rules of thumb:
- **Inference is self-contained.** `TwoStageClassifier` needs only the bundle in
  `data/`; no `/tmp`, no datasets, no network.
- **Rules never produce a false positive.** Each critical rule is validated to 0 FP on
  17k+ real benign commands; ambiguous/dual-use cases are left to the ML layer.
- **The feature order is frozen.** Changing it invalidates the shipped pickle — see
  [features.md](features.md).

## What's *not* here

The library is a pure-ML classifier. There is no web server, session store, or training
orchestrator in the shipped package — only the predictor, its rules/features, and the
training primitives the rebuild tool uses. Retraining lives in `tools/` (see
[training.md](training.md)).
