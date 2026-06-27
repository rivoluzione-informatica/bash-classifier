"""Train the two base estimators + score the equal-weight average."""
from __future__ import annotations

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression

from bash_classifier.training.constants import SEED


def train_hgb(X_train, y_train) -> HistGradientBoostingClassifier:
    hgb = HistGradientBoostingClassifier(
        max_iter=400, max_depth=8, learning_rate=0.08,
        l2_regularization=0.5,
        early_stopping=True, validation_fraction=0.15,
        random_state=SEED,
    )
    Xs = X_train.toarray() if hasattr(X_train, "toarray") else X_train
    hgb.fit(Xs, y_train)
    return hgb


def train_lr(Xtxt_train, y_train) -> LogisticRegression:
    lr = LogisticRegression(
        max_iter=2000, C=2.0,
        class_weight="balanced", solver="liblinear",
        random_state=SEED,
    )
    lr.fit(Xtxt_train, y_train)
    return lr


def ensemble_proba(hgb, lr, X_struct, X_text) -> np.ndarray:
    """0.5·p_hgb + 0.5·p_lr — equal weight average."""
    Xs = X_struct.toarray() if hasattr(X_struct, "toarray") else X_struct
    p_hgb = hgb.predict_proba(Xs)[:, 1]
    p_lr = lr.predict_proba(X_text)[:, 1]
    return 0.5 * p_hgb + 0.5 * p_lr
