"""BaseClassifier ABC. Lives in its own module so test doubles and future
non-ML classifiers can inherit without dragging the joblib stack."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class BaseClassifier(ABC):
    @abstractmethod
    def predict(self, content: str) -> dict[str, Any]:
        """Classify `content` → at least `{label, confidence}` dict."""
