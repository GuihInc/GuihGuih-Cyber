"""Measure the local model's false-alarm rate on software YOU vouch for (development tool, read-only).

Point it at folders that hold software you know is legitimate (for example C:\\Windows\\System32,
C:\\Program Files). It parses every PE file there with the same code as the application (separate worker
process, timeouts, nothing is executed) and reports how many would have been flagged by the model. Every
flagged file counts as a false alarm, so do not include folders that may hold malware.

Nothing leaves the machine: no network, no upload. The report lists paths and SHA-256 hashes of the files
that scored high; it is for you, so do not publish it as is.

    python models/measure_fp.py --bundle models/sample --trusted-keys <folder with the .pub> \
        --root "C:\\Windows\\System32" --root "C:\\Program Files" --out fp-report.json
"""

import argparse
import hashlib
import json
import math
import os
import sys
import time
from collections.abc import Iterable
from pathlib import Path

PE_SUFFIXES = {".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".drv", ".efi", ".pyd", ".mui"}
THRESHOLD_GRID = (0.5, 0.8, 0.9, 0.95, 0.99, 0.999)


def wilson_upper(hits: int, n: int, z: float = 1.96) -> float:
    """Upper end of the 95% Wilson interval for a rate hits/n (n=0 gives 1.0: nothing is known)."""
    if n <= 0:
        return 1.0
    p = hits / n
    denom = 1 + z * z / n
    centre = p + z * z / (2 * n)
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return min(1.0, (centre + margin) / denom)


def quantile(sorted_values: list[float], q: float) -> float:
    if not sorted_values:
        return float("nan")
    return sorted_values[min(len(sorted_values) - 1, int(q * len(sorted_values)))]


def iter_candidates(roots: Iterable[Path], suffixes: set[str]) -> Iterable[Path]:
    """Regular files with a PE-like extension; symlinks (files and folders) are never followed."""
    for root in roots:
        for folder, dirs, files in os.walk(root, followlinks=False):
            dirs[:] = sorted(d for d in dirs if not os.path.islink(os.path.join(folder, d)))
            for name in sorted(files):
                path = Path(folder, name)
                if path.suffix.lower() in suffixes and not path.is_symlink():
                    yield path


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def measure(engine, roots: list[Path], *, max_files: int = 0, suffixes: set[str] | None = None, top: int = 20, progress=None) -> dict:
    """Score every candidate file with `engine.score(handle, size)`; failures are counted, never treated as clean."""
    scores: list[tuple[float, Path]] = []
    errors: dict[str, int] = {}
    skipped = 0
    threshold = None
    model = None
    started = time.monotonic()
    for index, path in enumerate(iter_candidates(roots, suffixes or PE_SUFFIXES), start=1):
        if max_files and index > max_files:
            break
        try:
            with open(path, "rb") as handle:
                size = os.fstat(handle.fileno()).st_size
                scored = engine.score(handle, size)
        except Exception as exc:  # unreadable file, parser failure, timeout: reported, not hidden
            errors[type(exc).__name__] = errors.get(type(exc).__name__, 0) + 1
            continue
        if scored is None:
            skipped += 1
            continue
        score, bundle = scored
        threshold, model = bundle.threshold, bundle.name
        scores.append((score, path))
        if progress and len(scores) % 500 == 0:
            progress(len(scores))
    values = sorted(score for score, _ in scores)
    n = len(values)
    flagged = [(s, p) for s, p in scores if threshold is not None and s >= threshold]
    by_threshold = []
    for grid in sorted({*THRESHOLD_GRID, *([threshold] if threshold else [])}):
        hits = sum(1 for v in values if v >= grid)
        by_threshold.append({"threshold": round(grid, 4), "flagged": hits, "rate": hits / n if n else None, "rate_upper_95": wilson_upper(hits, n)})
    return {
        "model": model,
        "model_threshold": threshold,
        "evaluated": n,
        "not_evaluated_not_pe_or_out_of_size": skipped,
        "errors": errors,
        "flagged_at_model_threshold": len(flagged),
        "false_alarm_rate": (len(flagged) / n) if n else None,
        "false_alarm_rate_upper_95": wilson_upper(len(flagged), n),
        "score_quantiles": {str(q): quantile(values, q) for q in (0.5, 0.9, 0.99, 0.999, 1.0)},
        "by_threshold": by_threshold,
        "highest_scores": [{"score": round(s, 4), "path": str(p), "sha256": sha256_of(p)} for s, p in sorted(scores, reverse=True, key=lambda item: item[0])[:top]],
        "seconds": round(time.monotonic() - started, 1),
        "note": (
            "Cada arquivo sinalizado conta como falso alarme porque você afirma que estas pastas são legítimas. "
            "O intervalo é de 95% (Wilson) para ESTES arquivos; software de outras máquinas pode se comportar diferente. "
            "Erros de análise não entram na taxa e devem ser lidos à parte."
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bundle", required=True, type=Path, help="folder with model.onnx, manifest.json, manifest.sig")
    parser.add_argument("--trusted-keys", required=True, type=Path, help="folder with the public keys you trust")
    parser.add_argument("--root", action="append", required=True, type=Path, help="folder of software you vouch for (repeatable)")
    parser.add_argument("--out", type=Path, help="write the JSON report here")
    parser.add_argument("--max-files", type=int, default=0, help="stop after this many candidate files (0 = all)")
    args = parser.parse_args(argv)

    from guihguih_cyber.engines import EngineError
    from guihguih_cyber.engines.ai import LocalAiEngine

    engine = LocalAiEngine(args.bundle, args.trusted_keys)
    status = engine.status()
    if not status.available:
        print(f"IA local indisponível: {status.detail}", file=sys.stderr)
        return 2
    print(status.detail)
    try:
        report = measure(engine, [r for r in args.root if r.is_dir()], max_files=args.max_files, progress=lambda n: print(f"  {n} arquivos avaliados…"))
    except EngineError as exc:
        print(f"falha: {exc}", file=sys.stderr)
        return 2
    finally:
        engine.close()
    rate = report["false_alarm_rate"]
    print(
        f"avaliados: {report['evaluated']}  sinalizados: {report['flagged_at_model_threshold']}  "
        f"taxa: {'n/d' if rate is None else f'{rate:.4%}'}  (limite superior 95%: {report['false_alarm_rate_upper_95']:.4%})  erros: {report['errors'] or 0}"
    )
    if args.out:
        args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"relatório: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
