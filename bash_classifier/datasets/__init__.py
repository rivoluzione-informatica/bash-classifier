"""Reproducible dataset generators.

Three independent, deterministic generators backed by fixed seeds.
Each module exports `generate_dataset()` (or `generate()` for the unseen
variants) and a `main()` CLI entry that writes the standard JSONL filename
at the repo root.

  synthetic            → synthetic_dataset.jsonl  (seed 42, training)
  unseen_calibration   → unseen_test.jsonl        (seed 99, threshold tuning)
  unseen_honest        → unseen_honest.jsonl      (seed 7777, final honest eval)

Critical invariant: the three template pools are DISJOINT. unseen_honest
must never share script content with the other two — that would defeat
the purpose of having an independent generalization test.
"""
from bash_classifier.datasets import (  # noqa: F401
    synthetic,
    unseen_calibration,
    unseen_honest,
)

__all__ = ["synthetic", "unseen_calibration", "unseen_honest"]
