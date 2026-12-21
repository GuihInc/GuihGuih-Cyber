"""Check that the vendored extractor produces exactly the vectors upstream thrember produces from the same raw rows.

Needs the upstream package (``pip install git+https://github.com/FutureComputing4AI/EMBER2024``). Its Authenticode
dependencies (signify/oscrypto) may not load on every system, so they are stubbed here: they are only needed for the
feature group the application removes, whose 8 dimensions are cut out of the upstream vector before comparing.

Run: python models/check_parity.py --data data/ember2024-sample [--rows 3000]  (rows are spread evenly over every sampled file)
"""

import argparse
import json
import sys
import types
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", required=True, type=Path)
    parser.add_argument("--rows", type=int, default=3000)
    args = parser.parse_args()

    for name in ("signify", "signify.authenticode"):
        sys.modules.setdefault(name, types.ModuleType(name))
    sys.modules["signify.authenticode"].SignedPEFile = object  # type: ignore[attr-defined]
    from thrember import PEFeatureExtractor as Upstream

    from guihguih_cyber.pe_features import PEFeatureExtractor as Vendored

    upstream, vendored = Upstream(), Vendored()
    offset = 0
    cut = None
    for feature in upstream.features:
        if feature.name == "authenticode":
            cut = (offset, offset + feature.dim)
        offset += feature.dim
    assert cut is not None and upstream.dim - 8 == vendored.dim, "unexpected feature layout"

    manifest = json.loads((args.data / "MANIFEST.json").read_text())
    per_file = max(1, args.rows // len(manifest["files"]))  # spread over every week, split and file type
    checked = mismatches = 0
    for entry in manifest["files"]:
        with (args.data / entry["file"]).open("rb") as handle:
            for _, line in zip(range(per_file), handle, strict=False):
                raw = json.loads(line)
                a = np.delete(upstream.process_raw_features(raw), range(*cut))
                b = vendored.process_raw_features(raw)
                mismatches += not np.array_equal(a, b)
                checked += 1
    print(f"compared {checked} real EMBER2024 rows: {mismatches} mismatching vectors")
    return 1 if mismatches else 0


if __name__ == "__main__":
    sys.exit(main())
