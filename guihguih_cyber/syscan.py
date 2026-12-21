"""What "scan this computer" means on each OS: the system drive / root file system, minus pseudo and removable mounts.

Read-only planning only; the scan itself is the ordinary scanner (no symlinks or junctions followed, cloud-only
placeholders never opened, nothing moved or deleted).
"""

import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class SystemScan:
    label: str  # "o Windows", "o Mac", "o Linux"
    root: Path
    exclude: tuple[Path, ...]


def system_scan(platform: str | None = None, environ: Mapping[str, str] | None = None, data_dir: Path | None = None) -> SystemScan:
    platform = platform or sys.platform
    environ = os.environ if environ is None else environ
    extra = (data_dir,) if data_dir else ()  # our own history/quarantine folder holds nothing to analyse
    if platform == "win32":
        drive = environ.get("SystemDrive", "C:").rstrip("\\/") or "C:"
        return SystemScan("o Windows", Path(drive + "\\"), extra)
    if platform == "darwin":
        mac_skip = ("/dev", "/Volumes", "/System/Volumes", "/Network", "/private/var/vm")
        return SystemScan("o Mac", Path("/"), tuple(Path(p) for p in mac_skip) + extra)
    linux_skip = ("/proc", "/sys", "/dev", "/run", "/mnt", "/media")
    return SystemScan("o Linux", Path("/"), tuple(Path(p) for p in linux_skip) + extra)
