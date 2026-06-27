"""Models package public surface.

    from bash_classifier.models import TwoStageClassifier, BaseClassifier

`TwoStageClassifier` is the production predictor (line-expert + aggregator);
`BaseClassifier` is the ABC it implements.
"""
from bash_classifier.models.base import BaseClassifier
from bash_classifier.models.two_stage import TwoStageClassifier, load_two_stage_bundle

__all__ = [
    "BaseClassifier",
    "TwoStageClassifier",
    "load_two_stage_bundle",
]
