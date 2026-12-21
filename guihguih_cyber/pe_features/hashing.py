"""Pure-Python stand-in for scikit-learn's ``FeatureHasher`` (MurmurHash3, 32-bit, seed 0).

The EMBER feature vectors use the hashing trick. scikit-learn is a heavy dependency that this
application does not otherwise need, so the exact same hashing is implemented here. Equivalence
with scikit-learn is checked in ``tests/test_pe_features.py`` (reference values) and the whole extractor
against upstream thrember on real EMBER2024 rows by ``models/check_parity.py``.
"""

import numpy as np

_MASK = 0xFFFFFFFF


def murmurhash3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86 32-bit, returned as a signed int32 (like ``sklearn.utils.murmurhash3_32``)."""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h = seed & _MASK
    length = len(data)
    for i in range(0, length - length % 4, 4):
        k = int.from_bytes(data[i : i + 4], "little")
        k = (k * c1) & _MASK
        k = ((k << 15) | (k >> 17)) & _MASK
        k = (k * c2) & _MASK
        h ^= k
        h = ((h << 13) | (h >> 19)) & _MASK
        h = (h * 5 + 0xE6546B64) & _MASK
    tail = data[length - length % 4 :]
    k = 0
    if len(tail) >= 3:
        k ^= tail[2] << 16
    if len(tail) >= 2:
        k ^= tail[1] << 8
    if len(tail) >= 1:
        k ^= tail[0]
        k = (k * c1) & _MASK
        k = ((k << 15) | (k >> 17)) & _MASK
        k = (k * c2) & _MASK
        h ^= k
    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & _MASK
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & _MASK
    h ^= h >> 16
    return h - 0x100000000 if h >= 0x80000000 else h


class _Dense:
    def __init__(self, array: np.ndarray):
        self._array = array

    def toarray(self) -> np.ndarray:
        return self._array


class FeatureHasher:
    """Subset of scikit-learn's FeatureHasher: ``input_type`` "string" or "pair", dense float64 output."""

    def __init__(self, n_features: int, input_type: str = "string", alternate_sign: bool = True):
        if input_type not in ("string", "pair"):
            raise ValueError("input_type must be 'string' or 'pair'")
        self.n_features = n_features
        self.input_type = input_type
        self.alternate_sign = alternate_sign

    def transform(self, raw_X) -> _Dense:
        rows = list(raw_X)
        out = np.zeros((len(rows), self.n_features), dtype=np.float64)
        for r, row in enumerate(rows):
            items = ((f, 1) for f in row) if self.input_type == "string" else row
            for feature, value in items:
                value = float(value)
                if value == 0:
                    continue
                h = murmurhash3_32(feature.encode("utf-8") if isinstance(feature, str) else feature, 0)
                if self.alternate_sign:
                    value *= 1 if h >= 0 else -1
                out[r, abs(h) % self.n_features] += value
        return _Dense(out)
