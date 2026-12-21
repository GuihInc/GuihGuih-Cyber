"""Native protection report, driven by simulated OS output (each OS's real tools exist only there)."""

import json
import subprocess

from guihguih_cyber import native_protection as np_
from guihguih_cyber.defender import DefenderError
from guihguih_cyber.native_protection import detect


def by_name(items):
    return {i.name: i for i in items}


def test_linux_with_apparmor_and_selinux_permissive():
    files = {"/sys/module/apparmor/parameters/enabled": "Y", "/sys/fs/selinux/enforce": "0"}
    items = by_name(detect("linux", read_text=files.get))
    assert items["AppArmor"].present and not items["SELinux"].present and "permissivo" in items["SELinux"].detail
    assert "ClamAV" in items["Antivírus do sistema"].detail and not items["Antivírus do sistema"].present
    assert not any(i.on_demand_scan for i in items.values())


def test_linux_nothing_present_is_reported_not_invented():
    items = by_name(detect("linux", read_text=lambda p: None))
    assert not items["AppArmor"].present and not items["SELinux"].present and "não presente" in items["SELinux"].detail


def test_macos_reports_gatekeeper_xprotect_sip():
    def run(cmd):
        return {"/usr/sbin/spctl": "assessments enabled\n", "/usr/bin/csrutil": "System Integrity Protection status: enabled.\n"}[cmd[0]]

    items = by_name(detect("darwin", run=run, read_plist=lambda p: {"CFBundleShortVersionString": "5301"} if "/Library/Apple" in p else None))
    assert items["Gatekeeper"].present and items["System Integrity Protection"].present
    assert items["XProtect (antimalware da Apple)"].present and "5301" in items["XProtect (antimalware da Apple)"].detail
    assert not any(i.on_demand_scan for i in items.values())  # no public on-demand interface: stated, not faked


def test_macos_gatekeeper_disabled_and_tools_missing():
    def run(cmd):
        if cmd[0].endswith("spctl"):
            return "assessments disabled"
        raise FileNotFoundError

    items = by_name(detect("darwin", run=run, read_plist=lambda p: None))
    assert not items["Gatekeeper"].present
    assert not items["XProtect (antimalware da Apple)"].present
    assert "System Integrity Protection" not in items


def test_macos_run_errors_are_contained():
    def run(cmd):
        raise subprocess.TimeoutExpired(cmd, 15)

    items = detect("darwin", run=run, read_plist=lambda p: None)
    assert items and not any(i.present for i in items)


def test_windows_lists_other_registered_antivirus(monkeypatch):
    status = {"AntivirusEnabled": True, "RealTimeProtectionEnabled": True, "AMProductVersion": "4", "SignatureVersion": "1", "SignatureUpdated": "2030-01-01T00:00:00+00:00"}
    monkeypatch.setattr(np_, "_run_powershell", lambda *a, **k: json.dumps(status))
    monkeypatch.setattr(np_.Defender, "status", lambda self: __import__("guihguih_cyber.defender", fromlist=["x"]).DefenderStatus(True, "ativo"))
    items = by_name(detect("win32", powershell=lambda s: json.dumps(["Windows Defender", "Contoso AV"])))
    assert items["Microsoft Defender"].present and items["Microsoft Defender"].on_demand_scan
    assert "Contoso AV" in items["Outros antivírus registrados"].detail and "Windows Defender" not in items["Outros antivírus registrados"].detail


def test_windows_security_center_failure_is_reported(monkeypatch):
    from guihguih_cyber.defender import DefenderStatus

    monkeypatch.setattr(np_.Defender, "status", lambda self: DefenderStatus(False, "indisponível"))

    def boom(script):
        raise DefenderError("acesso negado")

    items = by_name(detect("win32", powershell=boom))
    assert not items["Central de Segurança do Windows"].present and "acesso negado" in items["Central de Segurança do Windows"].detail


def test_scripts_are_read_only():
    assert "Set-" not in np_._SECURITY_CENTER_SCRIPT and "Remove-" not in np_._SECURITY_CENTER_SCRIPT
