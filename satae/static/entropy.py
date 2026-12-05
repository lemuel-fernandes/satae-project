"""Byte-level helpers used by the static analyzer."""

from __future__ import annotations

import math
from collections import Counter


def shannon_entropy(data: bytes) -> float:
    """Return Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def normalized_entropy(data: bytes) -> float:
    """Return entropy scaled to the 0.0-1.0 range."""
    return min(shannon_entropy(data) / 8.0, 1.0)


def chunk_entropies(data: bytes, chunk_size: int = 4096) -> list[float]:
    """Return entropy for each chunk, useful for spotting encrypted regions."""
    if not data:
        return []
    return [
        shannon_entropy(data[offset : offset + chunk_size])
        for offset in range(0, len(data), chunk_size)
    ]


def printable_ratio(data: bytes) -> float:
    """Fraction of bytes that are printable ASCII or common whitespace."""
    if not data:
        return 0.0
    printable = sum(1 for byte in data if 32 <= byte <= 126 or byte in (9, 10, 13))
    return printable / len(data)


def shannon_entropy_text(value: str) -> float:
    return shannon_entropy(value.encode("utf-8", errors="ignore"))
