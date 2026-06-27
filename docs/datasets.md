# Datasets

What ships in the repo, what you build locally, and how to wire external corpora.

> ⚠️ The example attack payloads in the shipped datasets use documentation-range IPs and
> placeholder keys. They exist to train a detector. No live malware is redistributed — see
> [`dataset/real/README.md`](../dataset/real/README.md) and [`SECURITY.md`](../SECURITY.md).

## Shipped (synthetic / handcrafted)

These are tracked and are what the model trains and is evaluated on.

| File | Rows | Role |
|---|---|---|
| `synthetic_dataset.jsonl` | ~17.5k | Primary synthetic corpus (balanced safe/unsafe). |
| `synthetic_dataset.augmented.jsonl` | ~23.5k | Augmented variant used during training. |
| `unseen_test.jsonl` | 500 | Unseen set used to tune the decision threshold. |
| `unseen_honest.jsonl` | 200 | Independent honest holdout (memorisation check). |
| `dataset/taglio4/taglio4_{safe,unsafe}.jsonl` | ~1.9k / 282 | Hand-curated v4 safe/unsafe examples. |
| `dataset/adversarial-*.jsonl` | — | Adversarial attack + safe-counter batches (handcrafted + model-generated). |
| `dataset/honest-bench-v2.jsonl` | 331 | Honest-but-complex benign benchmark (the FP axis). |
| `dataset/ci-injection.jsonl` | 13 | CI-injection attack examples. |
| `dataset/sources/` | — | Raw text the `.jsonl` files are generated from. |

Each row is `{"script_content" | "command": "...", "label": "safe" | "unsafe", ...}`.

## Not shipped (real-derived)

`dataset/real/` holds a **recipe and provenance**, not data. Real benign and malware
corpora are referenced, never vendored. Build them locally — see
[`dataset/real/README.md`](../dataset/real/README.md):

```bash
tools/fetch_benign_real.sh        # clone external benign sources (oh-my-bash, bash-it, …)
python tools/build_real_corpus.py # -> dataset/real/benign.jsonl
python tools/fetch_malwarebazaar.py  # real malware (needs MB_AUTH_KEY); never committed
```

## External corpora

Some build/eval tools read an external corpus repo (real human commands + technique
catalogs). It is **not vendored**; point an env var at it:

```bash
export BASH_DATASETS_DIR=/path/to/bash-datasets/data   # nl2bash, tldr, gtfobins, atomic, kypo …
export MB_AUTH_KEY=...                                  # optional: real malware via MalwareBazaar
```

Attribution for every referenced source is in [`NOTICE`](../NOTICE).

## Regenerating the synthetic data

```bash
python data_generator.py     # synthetic_dataset.jsonl
python generate_honest.py    # honest holdout
python generate_unseen.py    # unseen calibration set
```

These shim `bash_classifier.datasets.{synthetic,unseen_honest,unseen_calibration}`.
