"""Download a reproducible SAMPLE of EMBER2024 (Win32 + Win64 PE features and labels).

The dataset holds extracted features and labels only, never the files themselves, so no malware is
downloaded, opened or executed. Zip members are read with HTTP range requests, so the multi-gigabyte
archives are not downloaded whole. The dataset revision is pinned and every produced file is hashed
into MANIFEST.json, together with the license read from the dataset card at fetch time.

Usage: python models/fetch_sample.py --out data/ember2024-sample [--train-weeks 8 --test-weeks 4 --rows 5000 --seed 1]
Dataset: https://huggingface.co/datasets/joyce8/EMBER2024 (card says Apache-2.0).
"""

import argparse
import hashlib
import io
import json
import random
import re
import sys
import urllib.request
import zipfile
from datetime import UTC, datetime
from pathlib import Path

REPO = "joyce8/EMBER2024"
API = f"https://huggingface.co/api/datasets/{REPO}"


def http_json(url: str):
    with urllib.request.urlopen(url, timeout=60) as response:
        return json.load(response)


class RangeFile(io.RawIOBase):
    """Seekable read-only file over HTTP range requests (for zipfile)."""

    def __init__(self, url: str):
        self.url, self.pos = url, 0
        with urllib.request.urlopen(urllib.request.Request(url, method="HEAD"), timeout=60) as response:
            self.size = int(response.headers["Content-Length"])

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        self.pos = offset if whence == 0 else (self.pos + offset if whence == 1 else self.size + offset)
        return self.pos

    BLOCK = 8 * 1024 * 1024  # read-ahead: zipfile asks for a few KB at a time

    def read(self, n=-1):
        n = self.size - self.pos if n < 0 else n
        if n <= 0 or self.pos >= self.size:
            return b""
        n = min(n, self.size - self.pos)
        cache = getattr(self, "_cache", None)
        if cache is None or not (cache[0] <= self.pos and self.pos + n <= cache[0] + len(cache[1])):
            start = self.pos
            end = min(max(self.pos + n, self.pos + self.BLOCK), self.size) - 1
            request = urllib.request.Request(self.url, headers={"Range": f"bytes={start}-{end}"})
            for attempt in range(4):
                try:
                    with urllib.request.urlopen(request, timeout=120) as response:
                        data = response.read()
                    break
                except OSError:
                    if attempt == 3:
                        raise
            self._cache = cache = (start, data)
        offset = self.pos - cache[0]
        chunk = cache[1][offset : offset + n]
        self.pos += len(chunk)
        return chunk

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)


def evenly(items: list, count: int) -> list:
    if count >= len(items):
        return list(items)
    return [items[round(i * (len(items) - 1) / (count - 1))] for i in range(count)] if count > 1 else [items[0]]


def sample_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo, rows: int, seed: int, out_path: Path) -> dict:
    """Reservoir-sample ``rows`` JSON lines from one zip member; write them sorted by position."""
    rnd = random.Random(f"{seed}:{info.filename}")
    reservoir: list[tuple[int, bytes]] = []
    total = 0
    with archive.open(info) as stream:
        for index, line in enumerate(io.BufferedReader(stream, 1 << 20)):
            if not line.strip():
                continue
            total += 1
            if len(reservoir) < rows:
                reservoir.append((index, line))
            else:
                j = rnd.randint(0, total - 1)
                if j < rows:
                    reservoir[j] = (index, line)
    reservoir.sort()
    digest = hashlib.sha256()
    labels = {0: 0, 1: 0}
    with out_path.open("wb") as handle:
        for _, line in reservoir:
            handle.write(line if line.endswith(b"\n") else line + b"\n")
            digest.update(line)
    for _, line in reservoir:
        label = json.loads(line).get("label")
        if label in (0, 1):
            labels[label] += 1
    return {"member": info.filename, "rows_in_member": total, "rows_kept": len(reservoir), "sha256": digest.hexdigest(), "benign": labels[0], "malicious": labels[1]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--train-weeks", type=int, default=8)
    parser.add_argument("--test-weeks", type=int, default=4)
    parser.add_argument("--rows", type=int, default=5000, help="rows kept per week and file type")
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args()

    info = http_json(API)
    revision = info["sha"]
    card = urllib.request.urlopen(f"https://huggingface.co/datasets/{REPO}/raw/{revision}/README.md", timeout=60).read().decode()
    license_id = (re.search(r"^license:\s*(\S+)", card, re.M) or [None, "unknown"])[1]
    print(f"revision {revision} license {license_id}", flush=True)
    if license_id.lower() != "apache-2.0":
        print("Unexpected dataset license; stop and review before training.", file=sys.stderr)
        return 2

    args.out.mkdir(parents=True, exist_ok=True)
    manifest = {
        "dataset": REPO,
        "revision": revision,
        "license": license_id,
        "fetched_at": datetime.now(UTC).isoformat(),
        "seed": args.seed,
        "rows_per_week_per_type": args.rows,
        "files": [],
    }
    plan = []
    for kind in ("Win32", "Win64"):
        for split, count in (("train", args.train_weeks), ("test", args.test_weeks)):
            plan.append((split, kind, f"{kind}_{split}.zip", count))
    plan.append(("challenge", "all", "challenge.zip", None))
    for split, kind, archive_name, count in plan:
        url = f"https://huggingface.co/datasets/{REPO}/resolve/{revision}/{archive_name}"
        archive = zipfile.ZipFile(RangeFile(url))
        members = sorted((i for i in archive.infolist() if i.filename.endswith(".jsonl")), key=lambda i: i.filename)
        chosen = members if count is None else evenly(members, count)
        for member in chosen:
            name = f"{split}__{Path(member.filename).name}"
            entry = sample_member(archive, member, args.rows if split != "challenge" else 10**9, args.seed, args.out / name)
            entry.update({"split": split, "type": kind, "file": name})
            manifest["files"].append(entry)
            print(f"{name}: kept {entry['rows_kept']}/{entry['rows_in_member']} (benign {entry['benign']}, malicious {entry['malicious']})", flush=True)
    (args.out / "MANIFEST.json").write_text(json.dumps(manifest, indent=2, sort_keys=True))
    print("done:", args.out / "MANIFEST.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
