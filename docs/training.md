# Training / rebuilding the model

The shipped `bash_classifier/data/model_two_stage.pkl` is ready to use — you only rebuild
to retrain on new data or change features.

## Rebuild the bundle

```bash
export BASH_DATASETS_DIR=/path/to/bash-datasets/data   # see datasets.md
python tools/build_two_stage_bundle.py
```

`build_two_stage_bundle.py`:

1. Trains the **line-expert** (`HistGradientBoosting + LogisticRegression` over char/word
   n-grams + structural + AST features) on the synthetic + technique + real-benign corpora.
2. Fits the **aggregator** over `agg_features` — the *same* function inference uses, so
   there is zero train/serve skew.
3. Tunes the **threshold** (P98 of aggregate scores on an independent real-benign
   calibration set).
4. Writes `model_two_stage.pkl` **and a fresh `two_stage_manifest.json` with the new
   SHA-256** into `bash_classifier/data/`, replacing the bundled model.

The training primitives live in `bash_classifier/training/` (`constants`, `vectorize`,
`ensemble`); the build orchestration and its helpers (`_two_stage_v3.py`, `_two_stage_v4.py`,
`_eval_harness.py`) live in `tools/`.

## Integrity

`TwoStageClassifier` verifies the model against the manifest's SHA-256 before unpickling.
Because the build step rewrites the manifest, a rebuilt bundle keeps loading cleanly. If
you hand-edit or swap the pickle without updating the manifest, loading raises
`ModelLoadError` (set `ENFORCE_MODEL_INTEGRITY=false` to bypass — dev only).

## Validate a rebuild

Always re-run the security suite before shipping a rebuilt model:

```bash
python tools/security_suite_50.py     # Tier-1 destructive + Tier-5 FP-control must stay perfect
pytest tests/integration/test_security_suite.py
```

See [evaluation.md](evaluation.md).

## Version pinning

The bundle is a scikit-learn pickle and is **not** forward-compatible across sklearn minor
releases. The runtime is pinned (`scikit-learn>=1.6,<1.7`) so the model loads. If you
rebuild on a newer sklearn, bump the pin to match the environment you built on — otherwise
users on the pinned range won't be able to load your bundle.
