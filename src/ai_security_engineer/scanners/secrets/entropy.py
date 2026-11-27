"""
Shannon entropy calculation for detecting high-randomness secret strings and API tokens.
"""

import math
from collections import Counter


def calculate_shannon_entropy(data: str) -> float:
    """
    Calculate the Shannon entropy of a string.
    Higher entropy indicates higher randomness typical of generated keys and tokens.
    """
    if not data:
        return 0.0

    length = len(data)
    counts = Counter(data)
    entropy = 0.0

    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)

    return entropy
