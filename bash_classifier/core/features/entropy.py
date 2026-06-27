"""Shannon entropy of a string (base-2)."""
import math
from collections import Counter


def calculate_entropy(data: str) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    e = 0.0
    for c in counts.values():
        p = c / n
        e -= p * math.log(p, 2)
    return e
