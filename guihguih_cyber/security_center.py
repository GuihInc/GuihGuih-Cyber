"""Read-only list of antivirus products registered with Windows Security Center.

Windows keeps a registry of installed antivirus products (WMI ``root/SecurityCenter2``). This only
reads it, to show which products exist and whether they report themselves as on and up to date.
The ``productState`` bit layout is not officially documented; it is decoded the way the community
documents it and the raw value is always shown so the reading can be checked. Nothing here changes
any product's configuration. The class does not exist on Windows Server editions.
"""

import json
import sys
from dataclasses import dataclass

from .defender import DefenderError, Runner, _as_list, _run_powershell

REQUIREMENTS = "Windows 10/11 (Central de Segurança do Windows). Não existe em edições Windows Server nem fora do Windows."
_SCRIPT = (
    "$items = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | "
    "ForEach-Object { [pscustomobject]@{Name=$_.displayName; State=[int]$_.productState; Exe=$_.pathToSignedProductExe} }); "
    "ConvertTo-Json -Compress -InputObject $items"
)


@dataclass(frozen=True)
class RegisteredAntivirus:
    name: str
    state_raw: int
    active: bool | None  # None: the state value was not understood
    signatures_current: bool | None
    executable: str | None

    @property
    def summary(self) -> str:
        active = {True: "ativo", False: "inativo", None: "estado não interpretado"}[self.active]
        sigs = {True: "assinaturas em dia", False: "assinaturas desatualizadas", None: "assinaturas: ?"}[self.signatures_current]
        return f"{self.name}: {active}, {sigs} (productState bruto 0x{self.state_raw:06X})"


def decode_state(state: int) -> tuple[bool | None, bool | None]:
    """Community-documented layout: 0xF000 nibble = product status (1 = on), 0x00F0 nibble = signatures (0 = current)."""
    status = (state & 0xF000) >> 12
    signatures = (state & 0x00F0) >> 4
    active = True if status == 1 else False if status in (0, 2, 3) else None
    current = True if signatures == 0 else False if signatures == 1 else None
    return active, current


class SecurityCenterError(RuntimeError):
    pass


def list_registered(runner: Runner | None = None, windows: bool | None = None) -> list[RegisteredAntivirus]:
    if not (sys.platform == "win32" if windows is None else windows):
        raise SecurityCenterError("disponível apenas no Windows")
    try:
        rows = _as_list((runner or _run_powershell)(_SCRIPT, {}, 30.0))
    except (DefenderError, ValueError, json.JSONDecodeError) as exc:
        raise SecurityCenterError(f"não foi possível consultar a Central de Segurança: {exc}") from exc
    found = []
    for row in rows:
        state = row.get("State")
        if not isinstance(state, int) or not row.get("Name"):
            continue
        active, current = decode_state(state)
        found.append(RegisteredAntivirus(str(row["Name"]), state, active, current, row.get("Exe")))
    return found
