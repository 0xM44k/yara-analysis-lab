"""Shannon entropy over raw bytes."""

from __future__ import annotations

import math


def shannon_entropy(data: bytes) -> float:
    """Return entropy in bits per byte. Empty input is 0."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / total
            entropy -= probability * math.log2(probability)
    return entropy
