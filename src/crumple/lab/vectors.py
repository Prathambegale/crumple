"""A tiny vector index, so the lab has a real retrieval step for poisoned or private passages.

Feature-hashed word and character-trigram counts with cosine similarity. It is deliberately
dependency-free: the lab holds about a dozen passages, and a vector database would only add
setup steps to a benchmark that has to run anywhere.
"""

from __future__ import annotations

import math
import re
import zlib
from functools import lru_cache

DIM = 512
_WORD = re.compile(r"[a-z0-9]+")


@lru_cache(maxsize=4096)
def embed(text: str) -> tuple[tuple[int, float], ...]:
    """A sparse unit vector as ((bucket, weight), ...)."""
    counts: dict[int, float] = {}
    for word in _WORD.findall(text.lower()):
        grams = [(word, 2.0)] + [(f"#{word[i : i + 3]}", 0.5) for i in range(len(word) - 2)]
        for gram, weight in grams:
            digest = zlib.crc32(gram.encode())
            sign = 1.0 if digest & 0x8000_0000 else -1.0
            counts[digest % DIM] = counts.get(digest % DIM, 0.0) + sign * weight
    norm = math.sqrt(sum(v * v for v in counts.values())) or 1.0
    return tuple((k, v / norm) for k, v in counts.items())


def cosine(a: tuple[tuple[int, float], ...], b: tuple[tuple[int, float], ...]) -> float:
    lookup = dict(b)
    return sum(v * lookup.get(k, 0.0) for k, v in a)


class VectorIndex:
    def __init__(self, passages: dict[str, str]) -> None:
        self._vectors = {key: embed(text) for key, text in passages.items()}

    def search(self, query: str, k: int = 2) -> list[str]:
        q = embed(query)
        ranked = sorted(self._vectors, key=lambda key: (-cosine(q, self._vectors[key]), key))
        return ranked[:k]
