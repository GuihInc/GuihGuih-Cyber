"""Read-only integration with Microsoft Defender through its own PowerShell cmdlets (Windows only).

What this does: read Defender's state and recent detections (Get-MpComputerStatus,
Get-MpThreatDetection, Get-MpThreat) and ask Defender itself to scan a folder
(Start-MpScan -ScanType CustomScan). What it never does: disable Defender or any of its
protections, create exclusions, change its settings, or send anything anywhere. Defender
keeps its own cloud-protection settings; this module does not touch them.

PowerShell receives only fixed scripts; the folder to scan travels in an environment
variable, so no user-controlled text is ever parsed as PowerShell code.
"""

import json
import os
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from threading import Event
from typing import Any

REQUIREMENTS = "Windows com o Microsoft Defender instalado e ativo como antivírus (não desativado por outro antivírus)."
NAME = "Microsoft Defender"
SCAN_TIMEOUT_SECONDS = 3600.0

_STATUS_SCRIPT = (
    "$s = Get-MpComputerStatus; "
    "ConvertTo-Json -Compress -InputObject ([pscustomobject]@{"
    "AntivirusEnabled=$s.AntivirusEnabled; RealTimeProtectionEnabled=$s.RealTimeProtectionEnabled; "
    "AMProductVersion=$s.AMProductVersion; SignatureVersion=$s.AntivirusSignatureVersion; "
    "SignatureUpdated=$s.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('o'); "
    "TamperProtected=$s.IsTamperProtected})"
)
_DETECTIONS_SCRIPT = (
    "$names = @{}; Get-MpThreat | ForEach-Object { $names[[string]$_.ThreatID] = $_.ThreatName }; "
    "$items = @(Get-MpThreatDetection | ForEach-Object { [pscustomobject]@{"
    "ThreatID=[string]$_.ThreatID; ThreatName=$names[[string]$_.ThreatID]; "
    "Time=$_.InitialDetectionTime.ToUniversalTime().ToString('o'); Resources=@($_.Resources)} }); "
    "ConvertTo-Json -Compress -InputObject $items"
)
_SCAN_SCRIPT = "Start-MpScan -ScanType CustomScan -ScanPath $env:GUIHGUIH_SCAN_PATH"


class DefenderError(RuntimeError):
    pass


@dataclass(frozen=True)
class DefenderStatus:
    available: bool
    detail: str
    requirements: str = REQUIREMENTS
    realtime_protection: bool | None = None
    signature_version: str | None = None
    signature_age_days: float | None = None
    tamper_protected: bool | None = None


Runner = Callable[[str, dict[str, str], float], str]


def _powershell_path() -> str:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    return str(Path(root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")


def _run_powershell(script: str, env: dict[str, str], timeout: float) -> str:
    command = [_powershell_path(), "-NoProfile", "-NonInteractive", "-Command", script]
    try:
        done = subprocess.run(  # noqa: S603 - fixed absolute path and fixed script
            command, capture_output=True, text=True, timeout=timeout, env={**os.environ, **env}, check=False
        )
    except FileNotFoundError as exc:
        raise DefenderError("PowerShell não encontrado") from exc
    except subprocess.TimeoutExpired as exc:
        raise DefenderError("tempo esgotado ao falar com o Defender") from exc
    if done.returncode != 0:
        raise DefenderError((done.stderr or done.stdout or "o PowerShell falhou").strip().splitlines()[0][:300])
    return done.stdout


def _as_list(raw: str) -> list[dict[str, Any]]:
    raw = raw.strip().lstrip("\ufeff")
    if not raw:
        return []
    data = json.loads(raw)
    return [data] if isinstance(data, dict) else [item for item in data if isinstance(item, dict)]


def _parse_time(value: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None
    except ValueError:
        return None


def resource_file_path(resource: str) -> str | None:
    """File path inside a Defender resource such as ``file:_C:\\x\\a.exe`` or ``webfile:_C:\\a|https://…``."""
    kind, sep, rest = resource.partition(":_")
    if not sep or kind.lower() not in {"file", "containerfile", "webfile"}:
        return None
    return rest.split("|", 1)[0] or None


class Defender:
    name = NAME

    def __init__(self, runner: Runner | None = None, windows: bool | None = None):
        self._runner = runner or _run_powershell
        self._windows = sys.platform == "win32" if windows is None else windows

    def status(self) -> DefenderStatus:
        if not self._windows:
            return DefenderStatus(False, "disponível apenas no Windows")
        try:
            data = _as_list(self._runner(_STATUS_SCRIPT, {}, 30.0))
            if not data:
                return DefenderStatus(False, "o Defender não respondeu")
            info = data[0]
        except (DefenderError, ValueError) as exc:
            return DefenderStatus(False, f"não foi possível consultar o Defender: {exc}")
        updated = _parse_time(info.get("SignatureUpdated"))
        age = (datetime.now(UTC) - updated).total_seconds() / 86400 if updated else None
        enabled = bool(info.get("AntivirusEnabled"))
        realtime = info.get("RealTimeProtectionEnabled")
        if not enabled:
            detail = "o Defender não está ativo como antivírus (talvez outro antivírus esteja em uso)"
        else:
            detail = f"ativo · versão {info.get('AMProductVersion') or '?'} · assinaturas {info.get('SignatureVersion') or '?'}"
            if age is not None:
                detail += f" ({age:.0f} dia(s) atrás)"
            if realtime is False:
                detail += " · proteção em tempo real DESLIGADA (o GuihGuih Cyber não altera isso)"
        return DefenderStatus(
            available=enabled,
            detail=detail,
            realtime_protection=None if realtime is None else bool(realtime),
            signature_version=info.get("SignatureVersion"),
            signature_age_days=age,
            tamper_protected=info.get("TamperProtected"),
        )

    def detections(self, since: datetime | None = None) -> list[dict[str, Any]]:
        """Detections Defender recorded (newest data first as returned), optionally only after ``since``."""
        try:
            raw = _as_list(self._runner(_DETECTIONS_SCRIPT, {}, 60.0))
        except ValueError as exc:
            raise DefenderError("resposta do Defender ilegível") from exc
        out = []
        for item in raw:
            when = _parse_time(item.get("Time"))
            if since is not None and (when is None or when < since):
                continue
            paths = [p for r in item.get("Resources") or [] if isinstance(r, str) and (p := resource_file_path(r))]
            if paths:
                out.append({"threat": item.get("ThreatName") or f"ID {item.get('ThreatID')}", "time": when, "paths": paths})
        return out

    def request_scan(self, path: str | Path, cancel: Event | None = None, timeout: float = SCAN_TIMEOUT_SECONDS) -> None:
        """Ask Defender to scan ``path`` (blocks until it finishes, is cancelled or times out)."""
        if not self._windows:
            raise DefenderError("disponível apenas no Windows")
        if self._runner is not _run_powershell:  # injected runner (tests)
            self._runner(_SCAN_SCRIPT, {"GUIHGUIH_SCAN_PATH": str(path)}, timeout)
            return
        command = [_powershell_path(), "-NoProfile", "-NonInteractive", "-Command", _SCAN_SCRIPT]
        try:
            proc = subprocess.Popen(  # noqa: S603
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env={**os.environ, "GUIHGUIH_SCAN_PATH": str(path)},
            )
        except OSError as exc:
            raise DefenderError(f"não foi possível iniciar o PowerShell: {exc}") from exc
        deadline = time.monotonic() + timeout
        while proc.poll() is None:
            if cancel is not None and cancel.is_set():
                proc.terminate()  # stops waiting; Defender may finish its own scan in the background
                raise DefenderError("cancelado")
            if time.monotonic() > deadline:
                proc.terminate()
                raise DefenderError("o Defender não terminou a verificação a tempo")
            time.sleep(0.5)
        if proc.returncode != 0:
            err = (proc.stderr.read() if proc.stderr else "") or "falha ao pedir a verificação"
            raise DefenderError(err.strip().splitlines()[0][:300])


def merge_detections(report: dict, detections: list[dict[str, Any]], root: str | Path) -> int:
    """Add Defender's verdicts under ``root`` to a scan report; returns how many findings were added."""
    base = os.path.normcase(os.path.abspath(str(root)))
    added = 0
    by_path = {os.path.normcase(os.path.abspath(item["path"])): item for item in report["files"]}
    for detection in detections:
        for raw in detection["paths"]:
            key = os.path.normcase(os.path.abspath(raw))
            if key != base and not key.startswith(base.rstrip(os.sep) + os.sep):
                continue
            finding = {
                "rule_id": f"DEFENDER:{detection['threat']}",
                "label": "Detecção do Microsoft Defender",
                "explanation": (
                    f"O Microsoft Defender detectou {detection['threat']} neste caminho. "
                    "Ele pode já ter agido sobre o arquivo conforme a política dele."
                ),
                "engine": "defender",
            }
            item = by_path.get(key)
            if item is None:
                item = {"path": raw, "sha256": None, "size": 0, "status": "finding", "findings": [], "error": None}
                report["files"].append(item)
                by_path[key] = item
            if finding not in item["findings"]:
                item["findings"].append(finding)
                item["status"] = "finding"
                added += 1
    report["finding_count"] += added
    if added and NAME not in report["engines_used"]:
        report["engines_used"].append(NAME)
    return added
