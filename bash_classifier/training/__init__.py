"""Training primitives for the two-stage line-expert.

Building blocks used by ``tools/build_two_stage_bundle.py`` to (re)train the
line-expert and fit the aggregator:

  - constants : SEED, STRUCT_NAMES, hyperparameters
  - vectorize : build_features() + the char/word TfidfVectorizers
  - ensemble  : train_hgb() / train_lr() + ensemble_proba()
"""
from bash_classifier.training.constants import SEED, STRUCT_NAMES

__all__ = ["SEED", "STRUCT_NAMES"]
