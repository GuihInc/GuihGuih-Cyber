"""PE feature extraction (vendored EMBER feature version 3): hashing parity, determinism, hostile input."""

import json
import os
import random
import sys
from pathlib import Path

import numpy as np
import pytest

pytest.importorskip("pefile")

from guihguih_cyber.pe_features import FEATURE_VERSION, PEFeatureExtractor  # noqa: E402
from guihguih_cyber.pe_features.hashing import FeatureHasher, murmurhash3_32  # noqa: E402

GOLDEN = json.loads((Path(__file__).parent / "data" / "hash_golden.json").read_text(encoding="utf-8"))


def minimal_pe(sections: int = 1) -> bytes:
    """A tiny but structurally valid 32-bit PE (harmless: its only code is NOPs), so pefile parses it for real."""
    import struct

    header = bytearray(0x200)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x40)
    header[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", header, 0x44, 0x14C, sections, 0, 0, 0, 0xE0, 0x102)
    optional = 0x58
    fields = (
        0x10B, 14, 0, 0x200 * sections, 0, 0, 0x1000, 0x1000, 0x1000, 0x400000, 0x1000, 0x200,
        4, 0, 0, 0, 4, 0, 0x1000 * (sections + 1), 0x200, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    )
    struct.pack_into("<HBBIIIIIIIIHHHHHHIIIIHHIIIIII", header, optional, *fields)
    section_table = optional + 0xE0
    for i in range(sections):
        struct.pack_into("<8sIIIIIIHHI", header, section_table + 40 * i, b".text" if i == 0 else b".data", 0x100, 0x1000 * (i + 1), 0x200, 0x200 * (i + 1), 0, 0, 0, 0, 0x60000020)
    return bytes(header) + b"\x90" * (0x200 * sections)


def test_minimal_pe_is_really_parsed_by_pefile():
    import pefile

    pe = pefile.PE(data=minimal_pe(2))
    assert pe.FILE_HEADER.NumberOfSections == 2 and [s.Name.rstrip(b"\0") for s in pe.sections] == [b".text", b".data"]
    extractor = PEFeatureExtractor()
    parsed = extractor.feature_vector(minimal_pe(2))
    junk = extractor.feature_vector(b"MZ" + b"\x90" * (len(minimal_pe(2)) - 2))
    assert np.isfinite(parsed).all() and not np.array_equal(parsed, junk)
    assert not np.array_equal(parsed, extractor.feature_vector(minimal_pe(1)))  # section count is reflected


def pip_launchers():
    """Real, harmless Windows executables shipped with pip's vendored distlib (when present)."""
    try:
        import pip._vendor.distlib as distlib
    except ImportError:
        return []
    return sorted(Path(distlib.__file__).parent.glob("*.exe"))


def test_hash_matches_scikit_learn_reference_values():
    # Reference values were produced with sklearn.utils.murmurhash3_32 / FeatureHasher.
    for text, expected in GOLDEN["hash"].items():
        assert murmurhash3_32(text.encode("utf-8")) == expected, text


@pytest.mark.parametrize("case", GOLDEN["cases"], ids=lambda c: f"{c['input_type']}-{c['alternate_sign']}-{c['n']}")
def test_feature_hasher_matches_scikit_learn_reference(case):
    tokens = [tuple(t) for t in case["tokens"]] if case["input_type"] == "pair" else case["tokens"]
    vector = FeatureHasher(case["n"], case["input_type"], case["alternate_sign"]).transform([tokens]).toarray()[0]
    indices = [int(i) for i in np.nonzero(vector)[0]]
    assert indices == [i for i, _ in case["nonzero"]]
    assert [float(vector[i]) for i in indices] == pytest.approx([v for _, v in case["nonzero"]])


def test_extractor_does_not_need_signify_or_scikit_learn():
    import guihguih_cyber.pe_features.features  # noqa: F401

    assert "signify" not in sys.modules and "oscrypto" not in sys.modules
    assert FEATURE_VERSION == "ember2024-v3-noauthenticode" and PEFeatureExtractor().dim == 2560


def test_vector_is_finite_deterministic_and_the_right_shape():
    extractor = PEFeatureExtractor()
    data = (b"MZ" + bytes(range(256)) * 20)[:4000]
    first, second = extractor.feature_vector(data), extractor.feature_vector(data)
    assert first.shape == (2560,) and first.dtype == np.float32
    assert np.isfinite(first).all() and np.array_equal(first, second)


@pytest.mark.skipif(not pip_launchers(), reason="pip's distlib launchers not available")
def test_real_pe_files_parse_into_rich_vectors():
    extractor = PEFeatureExtractor()
    for path in pip_launchers()[:3]:
        vector = extractor.feature_vector(path.read_bytes())
        assert np.isfinite(vector).all() and np.count_nonzero(vector) > 300  # a parsed PE fills many more slots than junk


def test_hostile_and_malformed_inputs_never_crash_or_produce_nan():
    extractor = PEFeatureExtractor()
    rnd = random.Random(0)
    good = pip_launchers()[0].read_bytes() if pip_launchers() else b"MZ" + os.urandom(5000)
    cases = {
        "mz only": b"MZ",
        "random": bytes(rnd.getrandbits(8) for _ in range(50_000)),
        "truncated": good[: len(good) // 3],
        "zeros": b"\0" * 50_000,
        "bit flips": bytes(b ^ 0xFF if rnd.random() < 0.02 else b for b in good),
        "e_lfanew far outside": b"MZ" + b"\0" * 58 + b"\xff\xff\xff\x7f" + b"\0" * 200,
    }
    for name, data in cases.items():
        vector = extractor.feature_vector(data)
        assert vector.shape == (2560,) and np.isfinite(vector).all(), name
