"""Streaming local scanner with SHA-256, bounded memory and cooperative cancellation."""

import hashlib
import os
import stat
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from threading import Event
from typing import Any

from .detection import evaluate
from .engines import Engine, EngineError, PathEngine

CHUNK_SIZE = 1024 * 1024
# Clean files kept with their SHA-256 in a report. Findings and errors are always
# kept; counters stay exact. Bounds memory on very large directory trees.
MAX_CLEAN_ENTRIES = 10_000
# Windows "files on demand" placeholders (OneDrive and similar): opening one downloads it, so a scan never opens them.
_CLOUD_ONLY_ATTRIBUTES = 0x1000 | 0x40000 | 0x400000  # OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS


def is_cloud_placeholder(file_stat) -> bool:
    return bool(getattr(file_stat, "st_file_attributes", 0) & _CLOUD_ONLY_ATTRIBUTES)


def _walk_files(root: Path, exclude: Sequence[Path | str], report: dict[str, Any]):
    """Regular files under root. Never follows symlinks or junctions, skips excluded folders and cloud-only placeholders."""
    excluded = {os.path.normcase(os.path.abspath(p)) for p in exclude}
    is_junction = getattr(os.path, "isjunction", lambda _p: False)
    for base, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if os.path.normcase(os.path.join(base, d)) not in excluded and not is_junction(os.path.join(base, d))]
        for name in names:
            path = Path(base) / name
            try:
                info = path.lstat()
            except OSError:
                yield path  # let the file scan report the error
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            if is_cloud_placeholder(info):
                report["skipped_cloud_only"] += 1
                continue
            yield path


def _scan_file(path: Path, cancel: Event | None = None, engines: Sequence[Engine] = ()) -> dict:
    digest = hashlib.sha256()
    matches: list[dict[str, str]] = []
    overlap = b""
    size = 0
    try:
        # Open without following a final symlink where the platform supports it.
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as handle:
            before = os.fstat(handle.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise OSError("O caminho não aponta para arquivo regular")
            while chunk := handle.read(CHUNK_SIZE):
                if cancel and cancel.is_set():
                    return {"path": str(path), "sha256": None, "size": size, "status": "cancelled", "findings": [], "error": None}
                size += len(chunk)
                digest.update(chunk)
                # Keep a small overlap so rules crossing chunk boundaries are detected.
                findings = evaluate(overlap + chunk, path.name)
                for finding in findings:
                    if finding not in matches:
                        matches.append(finding)
                overlap = (overlap + chunk)[-256:]
            notes: list[str] = []
            for engine in engines:
                handle.seek(0)
                try:
                    found = engine.scan_path(path, cancel) if isinstance(engine, PathEngine) else engine.scan(handle, size, path.name, cancel)
                    for finding in found:
                        if finding not in matches:
                            matches.append(finding)
                except EngineError as exc:
                    notes.append(f"{engine.name}: {exc}")
                except Exception as exc:  # an engine bug must not abort the whole scan
                    notes.append(f"{engine.name}: falha inesperada ({type(exc).__name__})")
            if cancel and cancel.is_set():
                return {"path": str(path), "sha256": None, "size": size, "status": "cancelled", "findings": [], "error": None}
            after = os.fstat(handle.fileno())
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
                raise OSError("Arquivo alterado durante a leitura; hash descartado")
        # An engine that failed on this file means "not fully checked", never "clean".
        status = "finding" if matches else ("incomplete" if notes else "clean_by_rules")
        return {"path": str(path), "sha256": digest.hexdigest(), "size": size, "status": status, "findings": matches, "error": "; ".join(notes) or None}
    except OSError as exc:
        return {"path": str(path), "sha256": None, "size": size, "status": "error", "findings": [], "error": f"{type(exc).__name__}: {exc}"}


def scan_path(
    root: Path | str,
    cancel: Event | None = None,
    progress=None,
    max_clean_entries: int = MAX_CLEAN_ENTRIES,
    engines: Sequence[Engine] = (),
    exclude: Sequence[Path | str] = (),
) -> dict:
    try:
        return _scan_path(root, cancel, progress, max_clean_entries, engines, exclude)
    finally:
        for engine in engines:  # engines may hold a worker process (the local AI); always release it
            close = getattr(engine, "close", None)
            if callable(close):
                close()


def _scan_path(
    root: Path | str,
    cancel: Event | None = None,
    progress=None,
    max_clean_entries: int = MAX_CLEAN_ENTRIES,
    engines: Sequence[Engine] = (),
    exclude: Sequence[Path | str] = (),
) -> dict:
    root = Path(root).expanduser().absolute()
    started = datetime.now(UTC).isoformat()
    started_clock = time.monotonic()
    report: dict[str, Any] = {
        "started_at": started,
        "root_path": str(root),
        "files": [],
        "files_scanned": 0,
        "finding_count": 0,
        "error_count": 0,
        "cancelled": False,
        "duration_seconds": 0.0,
        "clean_entries_omitted": 0,
        "incomplete_count": 0,
        "engines_used": [],
        "engine_notes": [],
        "skipped_cloud_only": 0,
    }
    # Check each engine once per scan; unavailable ones are skipped and reported.
    active: list[Engine] = []
    for engine in engines:
        status = engine.status()
        if status.available:
            active.append(engine)
            report["engines_used"].append(status.name)
        else:
            report["engine_notes"].append(f"{status.name} ativado, mas indisponível: {status.detail}")
    clean_kept = 0
    if not root.exists():
        report["error_count"] = 1
        report["files"].append({"path": str(root), "sha256": None, "size": 0, "status": "error", "findings": [], "error": "Caminho não encontrado"})
    else:
        candidates = [root] if root.is_file() or root.is_symlink() else None
        if root.is_symlink():
            report["error_count"] = 1
            report["files"].append({"path": str(root), "sha256": None, "size": 0, "status": "error", "findings": [], "error": "Symlink ignorado por segurança"})
            candidates = []
        iterator = iter(candidates) if candidates is not None else _walk_files(root, exclude, report)
        for path in iterator:
            if cancel and cancel.is_set():
                report["cancelled"] = True
                break
            item = _scan_file(path, cancel, active)
            if item["status"] == "clean_by_rules" and clean_kept >= max_clean_entries:
                report["clean_entries_omitted"] += 1
            else:
                clean_kept += item["status"] == "clean_by_rules"
                report["files"].append(item)
            if item["status"] == "cancelled":
                report["cancelled"] = True
                break
            report["files_scanned"] += item["status"] != "error"
            report["finding_count"] += len(item["findings"])
            report["error_count"] += item["status"] == "error"
            report["incomplete_count"] += item["status"] == "incomplete"
            if progress:
                progress(report["files_scanned"], item)
    report["duration_seconds"] = time.monotonic() - started_clock
    return report

