"""Risk-score vector — one hit-count per MITRE category.

Produces the 10 `risk_*` numeric features used by the ML model.
"""
import re

from bash_classifier.core.rules.categories import ALL_CATEGORIES


def get_risk_scores(content: str) -> dict[str, float]:
    """Return `{"risk_<category>": <hit_count>}` for every category.

    Each category contributes one feature: the count of its patterns that
    match at least once (NOT the total number of pattern matches — clamps
    noise from very long inputs).
    """
    scores: dict[str, float] = {}
    for cat_name, patterns in ALL_CATEGORIES.items():
        hits = sum(
            1 for regex in patterns.values()
            if re.search(regex, content, re.IGNORECASE)
        )
        scores[f"risk_{cat_name}"] = float(hits)
    return scores
