"""Read-only report of the protection the operating system itself provides.

Nothing here changes, disables or excludes anything, and nothing is sent anywhere. Each item says
what was actually observed and what it cannot tell. Only Windows exposes a documented way to ask
the built-in antivirus (Microsoft Defender) to scan on demand; macOS and Linux items are status
only, and the app says so instead of implying an integration that does not exist.
"""

import plistlib
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .defender import Defender, DefenderError, _run_powershell


@dataclass(frozen=True)
class NativeProtection:
    name: str
    present: bool  # False = absent, disabled or not observable
    detail: str
    requirements: str
    on_demand_scan: bool = False  # can this app ask it to scan a folder?


CommandRunner = Callable[[list[str]], str]

# Windows registers installed antivirus products in Security Center; names only, no state decoding.
_SECURITY_CENTER_SCRIPT = (
    "ConvertTo-Json -Compress -InputObject @(Get-CimInstance -Namespace root/SecurityCenter2 "
    "-ClassName AntiVirusProduct | ForEach-Object { $_.displayName })"
)
XPROTECT_PLISTS = (
    "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist",
    "/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist",
)


def _run(command: list[str]) -> str:
    done = subprocess.run(command, capture_output=True, text=True, timeout=15, check=False)  # noqa: S603 - fixed absolute commands
    return (done.stdout or "") + (done.stderr or "")


def _read(path: str) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def _windows(powershell: Callable[[str], str]) -> list[NativeProtection]:
    items = [_defender_item(Defender())]
    try:
        import json

        raw = powershell(_SECURITY_CENTER_SCRIPT).strip()
        names = [n for n in json.loads(raw or "[]") if isinstance(n, str)]
    except (DefenderError, ValueError) as exc:
        items.append(NativeProtection("Central de Segurança do Windows", False, f"não consultável: {exc}", "Windows cliente (não Server)"))
        return items
    others = [n for n in names if "defender" not in n.lower()]
    items.append(
        NativeProtection(
            "Outros antivírus registrados",
            bool(others),
            ("registrados: " + ", ".join(others) + ". O GuihGuih Cyber só lista; não controla nem lê os veredictos deles.") if others else "nenhum além do Defender",
            "Windows cliente com a Central de Segurança",
        )
    )
    return items


def _defender_item(defender: Defender) -> NativeProtection:
    status = defender.status()
    return NativeProtection("Microsoft Defender", status.available, status.detail, status.requirements, on_demand_scan=status.available)


def _macos(run: CommandRunner, read_plist: Callable[[str], dict | None]) -> list[NativeProtection]:
    requirements = "macOS"
    items = []
    try:
        gatekeeper = run(["/usr/sbin/spctl", "--status"]).lower()
        enabled = "enabled" in gatekeeper and "disabled" not in gatekeeper
        items.append(NativeProtection("Gatekeeper", enabled, "avaliações ativadas" if enabled else f"não ativo ou não observável ({gatekeeper.strip()[:80]})", requirements))
    except (OSError, subprocess.SubprocessError):
        items.append(NativeProtection("Gatekeeper", False, "não foi possível consultar o spctl", requirements))
    version = None
    for path in XPROTECT_PLISTS:
        info = read_plist(path)
        if info and info.get("CFBundleShortVersionString"):
            version = str(info["CFBundleShortVersionString"])
            break
    items.append(
        NativeProtection(
            "XProtect (antimalware da Apple)",
            version is not None,
            (
                f"assinaturas versão {version}. A Apple não oferece uma interface pública para pedir "
                "verificação sob demanda; por isso este app só mostra o estado."
            )
            if version
            else "não encontrado neste Mac",
            requirements,
        )
    )
    try:
        sip = run(["/usr/bin/csrutil", "status"]).lower()
        items.append(NativeProtection("System Integrity Protection", "enabled" in sip and "disabled" not in sip, sip.strip()[:120] or "sem resposta", requirements))
    except (OSError, subprocess.SubprocessError):
        pass
    return items


def _linux(read: Callable[[str], str | None]) -> list[NativeProtection]:
    items = []
    apparmor = read("/sys/module/apparmor/parameters/enabled")
    items.append(NativeProtection("AppArmor", apparmor == "Y", "ativo" if apparmor == "Y" else "não ativo neste kernel", "Linux com AppArmor"))
    enforce = read("/sys/fs/selinux/enforce")
    items.append(
        NativeProtection(
            "SELinux",
            enforce == "1",
            {"1": "ativo (enforcing)", "0": "presente em modo permissivo (só registra)"}.get(enforce or "", "não presente"),
            "Linux com SELinux",
        )
    )
    items.append(
        NativeProtection(
            "Antivírus do sistema",
            False,
            "o Linux não traz antivírus de arquivos nativo. Para assinaturas, ative o ClamAV em Motores de assinatura (AppArmor/SELinux limitam programas, mas não reconhecem malware).",
            "ClamAV (clamd) instalado por você",
        )
    )
    return items


def detect(
    platform: str | None = None,
    run: CommandRunner = _run,
    read_text: Callable[[str], str | None] = _read,
    read_plist: Callable[[str], dict | None] | None = None,
    powershell: Callable[[str], str] | None = None,
) -> list[NativeProtection]:
    platform = platform or sys.platform

    def plist(path: str) -> dict | None:
        try:
            with open(path, "rb") as handle:
                data = plistlib.load(handle)
            return data if isinstance(data, dict) else None
        except (OSError, plistlib.InvalidFileException, ValueError):
            return None

    if platform == "win32":
        return _windows(powershell or (lambda script: _run_powershell(script, {}, 30.0)))
    if platform == "darwin":
        return _macos(run, read_plist or plist)
    return _linux(read_text)


__all__ = ["NativeProtection", "detect"]
