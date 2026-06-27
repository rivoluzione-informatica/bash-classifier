"""TF-IDF vectorizers + sparse feature matrix assembly.

Vectorizer hyperparameters are part of the trained-model contract:
char(1-4 grams, 2000 features, min_df=2) + word(1-2 grams, 1500 features,
min_df=2) + a separate char_wb(1-3 grams, 4000 features, sublinear_tf) for
the LR view.
"""
from __future__ import annotations

import numpy as np
from scipy.sparse import csr_matrix, hstack
from sklearn.feature_extraction.text import TfidfVectorizer


def make_char_vectorizer() -> TfidfVectorizer:
    return TfidfVectorizer(
        ngram_range=(1, 4), analyzer="char_wb", max_features=2000, min_df=2,
    )


def make_word_vectorizer() -> TfidfVectorizer:
    return TfidfVectorizer(
        ngram_range=(1, 2), analyzer="word",
        token_pattern=r"[a-zA-Z0-9_/.-]+", max_features=1500, min_df=2,
    )


def make_text_vectorizer() -> TfidfVectorizer:
    """The char_wb 1-3 view used by the LR base model."""
    return TfidfVectorizer(
        ngram_range=(1, 3), analyzer="char_wb",
        max_features=4000, min_df=2, sublinear_tf=True,
    )


def build_features(
    texts: list[str], struct: np.ndarray,
    char_v: TfidfVectorizer, word_v: TfidfVectorizer,
    fit: bool,
):
    """Return the hstack(char_tfidf, word_tfidf, struct) sparse matrix."""
    if fit:
        Xc = char_v.fit_transform(texts)
        Xw = word_v.fit_transform(texts)
    else:
        Xc = char_v.transform(texts)
        Xw = word_v.transform(texts)
    Xs = csr_matrix(struct)
    return hstack([Xc, Xw, Xs]).tocsr()
