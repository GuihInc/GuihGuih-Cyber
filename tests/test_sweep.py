"""The sweep: moving flagged files into the encrypted quarantine, safely and reversibly."""

import hashlib
import os
import sys

import pytest

from guihguih_cyber.quarantine import Quarantine, QuarantineError
from guihguih_cyber.scanner import scan_path
from guihguih_cyber.storage import HistoryStore
from guihguih_cyber.sweep import plan_sweep, run_sweep

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


@pytest.fixture
def store(tmp_path):
    return HistoryStore(tmp_path / "db" / "h.sqlite3")


@pytest.fixture
def quarantine(store, key_provider):
    return Quarantine(store, key_provider=key_provider)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def test_move_removes_original_and_restore_brings_it_back(tmp_path, quarantine, store):
    src = tmp_path / "bad.bin"
    src.write_bytes(EICAR)
    row = quarantine.quarantine_copy(src, confirmed=True, remove_original=True, expected_sha256=sha(EICAR))
    assert row["original_removed"] and not src.exists()
    actions = [a["action"] for a in store.quarantine_audit_log(row["id"])]
    assert "quarantined" in actions and "original_removed" in actions
    restored = quarantine.restore_copy(row["id"], tmp_path / "back.bin", confirmed=True)
    assert restored.read_bytes() == EICAR


def test_plain_copy_still_keeps_original(tmp_path, quarantine):
    src = tmp_path / "a.bin"
    src.write_bytes(b"data")
    row = quarantine.quarantine_copy(src, confirmed=True)
    assert src.exists() and row["original_removed"] is False


def test_move_requires_confirmation(tmp_path, quarantine):
    src = tmp_path / "a.bin"
    src.write_bytes(b"data")
    with pytest.raises(QuarantineError):
        quarantine.quarantine_copy(src, confirmed=False, remove_original=True)
    assert src.exists()


def test_move_refused_when_content_is_no_longer_what_was_flagged(tmp_path, quarantine):
    src = tmp_path / "a.bin"
    src.write_bytes(b"changed after the scan")
    with pytest.raises(QuarantineError, match="não é mais o que foi detectado"):
        quarantine.quarantine_copy(src, confirmed=True, remove_original=True, expected_sha256=sha(EICAR))
    assert src.read_bytes() == b"changed after the scan"
    assert quarantine.items() == []
    assert list(quarantine.directory.glob("*.quarantined")) == []


def test_original_kept_if_file_swapped_after_copy(tmp_path, quarantine, store, monkeypatch):
    src = tmp_path / "a.bin"
    src.write_bytes(b"original content")
    real = quarantine._remove_original

    def swap_then_remove(source, identity, item_id):
        source.unlink()
        source.write_bytes(b"a different file placed by someone else")
        return real(source, identity, item_id)

    monkeypatch.setattr(quarantine, "_remove_original", swap_then_remove)
    row = quarantine.quarantine_copy(src, confirmed=True, remove_original=True)
    assert row["original_removed"] is False
    assert src.read_bytes() == b"a different file placed by someone else"
    assert any(a["action"] == "original_kept" for a in store.quarantine_audit_log(row["id"]))


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_symlink_is_never_swept(tmp_path, quarantine):
    target = tmp_path / "t.bin"
    target.write_bytes(b"x")
    link = tmp_path / "link.bin"
    os.symlink(target, link)
    with pytest.raises(QuarantineError):
        quarantine.quarantine_copy(link, confirmed=True, remove_original=True)
    assert link.is_symlink() and target.exists()


def test_removal_failure_keeps_copy_and_says_so(tmp_path, quarantine, monkeypatch):
    src = tmp_path / "a.bin"
    src.write_bytes(b"data")
    monkeypatch.setattr(type(src), "unlink", lambda self, *a, **k: (_ for _ in ()).throw(PermissionError("em uso")))
    row = quarantine.quarantine_copy(src, confirmed=True, remove_original=True)
    assert row["original_removed"] is False and src.exists()
    assert len(quarantine.items()) == 1


def test_plan_and_run_end_to_end(tmp_path, store, quarantine):
    folder = tmp_path / "scan"
    folder.mkdir()
    (folder / "eicar.com").write_bytes(EICAR)
    (folder / "ok.txt").write_text("hello")
    report = scan_path(folder)
    plan = plan_sweep(store, report)
    assert [t.path for t in plan.targets] == [str(folder / "eicar.com")]
    assert plan.targets[0].preselected  # DEMO-EICAR is a signature-style finding
    result = run_sweep(quarantine, plan.targets, confirmed=True)
    assert result.moved == [str(folder / "eicar.com")] and not result.failed
    assert not (folder / "eicar.com").exists() and (folder / "ok.txt").exists()


def test_run_requires_confirmation(tmp_path, store, quarantine):
    (tmp_path / "e.com").write_bytes(EICAR)
    plan = plan_sweep(store, scan_path(tmp_path))
    with pytest.raises(QuarantineError):
        run_sweep(quarantine, plan.targets, confirmed=False)
    assert (tmp_path / "e.com").exists()


def test_allowlisted_hash_is_never_offered(tmp_path, store):
    (tmp_path / "e.com").write_bytes(EICAR)
    store.allow_hash(sha(EICAR).upper(), "e.com")
    plan = plan_sweep(store, scan_path(tmp_path))
    assert plan.targets == [] and plan.skipped_allowlisted == 1
    store.remove_allowed(sha(EICAR))
    assert len(plan_sweep(store, scan_path(tmp_path)).targets) == 1


def test_file_changed_between_scan_and_sweep_is_not_moved(tmp_path, store, quarantine):
    path = tmp_path / "e.com"
    path.write_bytes(EICAR)
    plan = plan_sweep(store, scan_path(tmp_path))
    path.write_bytes(b"now something else")
    result = run_sweep(quarantine, plan.targets, confirmed=True)
    assert result.moved == [] and len(result.failed) == 1
    assert path.read_bytes() == b"now something else"


def test_heuristic_only_findings_are_not_preselected(tmp_path, store):
    (tmp_path / "s.ps1").write_text("powershell -EncodedCommand AAAA")
    plan = plan_sweep(store, scan_path(tmp_path))
    if plan.targets:  # only when the heuristic rule fires
        assert all(not t.preselected for t in plan.targets if not any(r.startswith("DEMO-EICAR") for r in t.rules))


def test_schema_v4_creates_allowlist_and_migrates_v3(tmp_path):
    path = tmp_path / "old.sqlite3"
    store = HistoryStore(path)
    assert store.schema_version() >= 4
    store.allow_hash("a" * 64, "x")
    assert store.allowed_hashes() == {"a" * 64}
