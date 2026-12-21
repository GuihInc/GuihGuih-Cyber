"""Defender integration, tested with simulated PowerShell output (real Defender only exists on Windows)."""

import json
import sys
from datetime import UTC, datetime, timedelta

import pytest

from guihguih_cyber import defender as d
from guihguih_cyber.defender import Defender, DefenderError, merge_detections, resource_file_path


def iso(delta_minutes=0):
    return (datetime.now(UTC) + timedelta(minutes=delta_minutes)).isoformat()


def runner_for(status=None, detections=None, fail=None):
    calls = []

    def run(script, env, timeout):
        calls.append((script, env))
        if fail:
            raise DefenderError(fail)
        if script == d._STATUS_SCRIPT:
            return json.dumps(status) if status is not None else ""
        if script == d._DETECTIONS_SCRIPT:
            return json.dumps(detections) if detections is not None else ""
        return ""

    run.calls = calls
    return run


def test_not_windows_is_reported_honestly():
    status = Defender(runner=runner_for(), windows=False).status()
    assert not status.available and "Windows" in status.detail


def test_status_healthy():
    info = {"AntivirusEnabled": True, "RealTimeProtectionEnabled": True, "AMProductVersion": "4.18", "SignatureVersion": "1.2.3", "SignatureUpdated": iso(-60 * 48), "TamperProtected": True}
    status = Defender(runner=runner_for(status=info), windows=True).status()
    assert status.available and status.realtime_protection and status.tamper_protected
    assert "2 dia" in status.detail and status.signature_age_days is not None and 1.9 < status.signature_age_days < 2.1


def test_status_warns_when_realtime_is_off_without_touching_it():
    info = {"AntivirusEnabled": True, "RealTimeProtectionEnabled": False, "AMProductVersion": "4", "SignatureVersion": "1", "SignatureUpdated": iso()}
    runner = runner_for(status=info)
    status = Defender(runner=runner, windows=True).status()
    assert status.available and "DESLIGADA" in status.detail
    assert all("Set-MpPreference" not in script and "Add-MpPreference" not in script for script, _ in runner.calls)


def test_status_when_another_av_is_active():
    status = Defender(runner=runner_for(status={"AntivirusEnabled": False}), windows=True).status()
    assert not status.available and "outro antivírus" in status.detail


def test_status_failure_and_garbage_are_unavailable_not_crashes():
    assert not Defender(runner=runner_for(fail="acesso negado"), windows=True).status().available
    assert not Defender(runner=lambda *a: "not json {", windows=True).status().available


def test_detections_parse_filter_and_ignore_non_files():
    raw = [
        {"ThreatID": "1", "ThreatName": "Virus:DOS/EICAR_Test_File", "Time": iso(), "Resources": ["file:_C:\\t\\eicar.com", "process:pid:4", "regkey:_HKLM\\x"]},
        {"ThreatID": "2", "ThreatName": "Old", "Time": iso(-600), "Resources": ["file:_C:\\old.exe"]},
        {"ThreatID": "3", "ThreatName": None, "Time": iso(), "Resources": ["webfile:_C:\\dl\\a.exe|https://x"]},
    ]
    found = Defender(runner=runner_for(detections=raw), windows=True).detections(since=datetime.now(UTC) - timedelta(minutes=5))
    assert [f["threat"] for f in found] == ["Virus:DOS/EICAR_Test_File", "ID 3"]
    assert found[0]["paths"] == ["C:\\t\\eicar.com"] and found[1]["paths"] == ["C:\\dl\\a.exe"]


def test_detections_single_object_and_empty_output():
    one = {"ThreatID": "1", "ThreatName": "X", "Time": iso(), "Resources": ["file:_C:\\a"]}
    assert len(Defender(runner=runner_for(detections=one), windows=True).detections()) == 1
    assert Defender(runner=runner_for(detections=None), windows=True).detections() == []


def test_resource_file_path():
    assert resource_file_path("file:_C:\\a\\b.exe") == "C:\\a\\b.exe"
    assert resource_file_path("containerfile:_C:\\a.zip->x") == "C:\\a.zip->x"
    assert resource_file_path("regkey:_HKLM\\x") is None and resource_file_path("junk") is None


def test_scan_request_passes_path_only_through_environment():
    runner = runner_for()
    evil = "C:\\x'; Remove-Item -Recurse C:\\ ; '"
    Defender(runner=runner, windows=True).request_scan(evil)
    script, env = runner.calls[-1]
    assert script == d._SCAN_SCRIPT and evil not in script and env == {"GUIHGUIH_SCAN_PATH": evil}


def test_scripts_never_change_defender_settings():
    for script in (d._STATUS_SCRIPT, d._DETECTIONS_SCRIPT, d._SCAN_SCRIPT):
        for forbidden in ("Set-MpPreference", "Add-MpPreference", "Remove-MpPreference", "ExclusionPath", "DisableRealtime", "Remove-MpThreat", "-Disable"):
            assert forbidden not in script


def test_scan_request_refused_off_windows():
    with pytest.raises(DefenderError):
        Defender(runner=runner_for(), windows=False).request_scan("/tmp")


def test_merge_adds_to_existing_and_new_items_only_under_root():
    base = "C:\\scan" if sys.platform == "win32" else "/scan"
    sep = "\\" if sys.platform == "win32" else "/"
    report = {"files": [{"path": f"{base}{sep}a.exe", "sha256": "a" * 64, "size": 1, "status": "clean_by_rules", "findings": [], "error": None}], "finding_count": 0, "engines_used": []}
    detections = [
        {"threat": "T1", "time": None, "paths": [f"{base}{sep}a.exe"]},
        {"threat": "T2", "time": None, "paths": [f"{base}{sep}gone.exe", f"{base}-other{sep}x.exe"]},
    ]
    assert merge_detections(report, detections, base) == 2
    by = {i["path"]: i for i in report["files"]}
    assert by[f"{base}{sep}a.exe"]["status"] == "finding" and by[f"{base}{sep}a.exe"]["findings"][0]["rule_id"] == "DEFENDER:T1"
    assert by[f"{base}{sep}gone.exe"]["sha256"] is None
    assert f"{base}-other{sep}x.exe" not in by
    assert report["finding_count"] == 2 and report["engines_used"] == ["Microsoft Defender"]
    assert merge_detections(report, detections, base) == 0  # idempotent


@pytest.mark.skipif(sys.platform != "win32", reason="real Defender exists only on Windows")
def test_real_defender_status_does_not_crash_on_windows():
    status = Defender().status()
    print("Defender real:", status)  # shown with -s; availability depends on the runner image
    assert isinstance(status.available, bool) and status.detail
