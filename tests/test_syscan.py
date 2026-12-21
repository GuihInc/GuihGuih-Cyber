"""What "scan this computer" covers, and the scanner's walking rules (exclusions, placeholders, junctions)."""

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from guihguih_cyber.scanner import is_cloud_placeholder, scan_path
from guihguih_cyber.syscan import system_scan


def test_windows_plan_is_the_system_drive_and_excludes_our_data(tmp_path):
    plan = system_scan("win32", {"SystemDrive": "D:"}, tmp_path)
    assert plan.label == "o Windows" and str(plan.root) == "D:\\"
    assert plan.exclude == (tmp_path,)
    assert str(system_scan("win32", {}, None).root) == "C:\\"


def test_unix_plans_skip_pseudo_and_removable_mounts(tmp_path):
    linux = system_scan("linux", {}, tmp_path)
    assert linux.root == Path("/") and {Path("/proc"), Path("/sys"), Path("/dev"), Path("/mnt"), tmp_path} <= set(linux.exclude)
    mac = system_scan("darwin", {}, None)
    assert mac.label == "o Mac" and Path("/Volumes") in mac.exclude and Path("/System/Volumes") in mac.exclude


def test_scan_skips_excluded_folders(tmp_path):
    (tmp_path / "keep").mkdir()
    (tmp_path / "skip" / "deep").mkdir(parents=True)
    (tmp_path / "keep" / "a.txt").write_text("a")
    (tmp_path / "skip" / "deep" / "b.txt").write_text("b")
    report = scan_path(tmp_path, exclude=[tmp_path / "skip"])
    assert [os.path.basename(f["path"]) for f in report["files"]] == ["a.txt"]


def test_scan_never_follows_symlinked_folders_or_files(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("x")
    root = tmp_path / "root"
    root.mkdir()
    (root / "real.txt").write_text("r")
    try:
        os.symlink(outside, root / "link-dir")
        os.symlink(outside / "secret.txt", root / "link.txt")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    assert [os.path.basename(f["path"]) for f in scan_path(root)["files"]] == ["real.txt"]


def test_cloud_only_placeholders_are_recognised_and_counted(monkeypatch, tmp_path):
    assert is_cloud_placeholder(SimpleNamespace(st_file_attributes=0x400000))  # RECALL_ON_DATA_ACCESS (OneDrive)
    assert is_cloud_placeholder(SimpleNamespace(st_file_attributes=0x1000))  # OFFLINE
    assert not is_cloud_placeholder(SimpleNamespace(st_file_attributes=0x20))  # ARCHIVE
    assert not is_cloud_placeholder(SimpleNamespace())  # no attribute on Linux/macOS
    (tmp_path / "local.txt").write_text("l")
    (tmp_path / "cloud.txt").write_text("c")
    import guihguih_cyber.scanner as scanner

    monkeypatch.setattr(scanner, "is_cloud_placeholder", lambda info: False)
    assert scan_path(tmp_path)["skipped_cloud_only"] == 0
    assert scan_path(tmp_path)["files_scanned"] == 2
    seen = []

    def fake(info):
        seen.append(info)
        return len(seen) == 1  # the first file looks like a placeholder

    monkeypatch.setattr(scanner, "is_cloud_placeholder", fake)
    report = scan_path(tmp_path)
    assert report["skipped_cloud_only"] == 1 and report["files_scanned"] == 1  # never opened, never hashed
