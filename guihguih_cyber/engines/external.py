"""Bridge to another antivirus' command-line scanner, run locally by the user's own choice.

The user picks the executable and the arguments. We never use a shell: the command is an argument
list and the file path is substituted into one argument. Exit codes are mapped explicitly (clean /
detection); any other code, a timeout or an unreadable result is an error, which the scanner turns
into "not fully checked", never "clean". Nothing is downloaded or uploaded by this application.
Whatever the other product does on its own (cloud lookups, auto-quarantine) follows that product's
own settings, which we neither read nor change. Only products that were really tested are named
as compatible in the documentation.
"""

import os
import re
import shlex
import subprocess
import time
from collections.abc import Sequence
from pathlib import Path
from threading import Event
from typing import BinaryIO

from . import EngineError, EngineStatus

PLACEHOLDER = "{path}"
OUTPUT_LIMIT = 64 * 1024
REQUIREMENTS = "Um antivírus instalado por você, com scanner de linha de comando, e o caminho do executável dele."
_FOUND = re.compile(r":\s*(.+?)\s+FOUND\s*$", re.MULTILINE)


def parse_codes(text: str) -> tuple[int, ...]:
    try:
        return tuple(int(part) for part in re.split(r"[,\s;]+", text.strip()) if part)
    except ValueError as exc:
        raise ValueError("Códigos de saída devem ser números separados por vírgula.") from exc


def split_args(template: str, windows: bool | None = None) -> list[str]:
    windows = (os.name == "nt") if windows is None else windows
    parts = shlex.split(template, posix=not windows)
    if windows:  # non-POSIX shlex keeps the quotes
        parts = [p[1:-1] if len(p) > 1 and p[0] == p[-1] and p[0] in "\"'" else p for p in parts]
    return parts


class ExternalCliEngine:
    needs_path = True

    def __init__(
        self,
        name: str,
        executable: str,
        args: Sequence[str],
        clean_codes: Sequence[int] = (0,),
        detect_codes: Sequence[int] = (1,),
        timeout: float = 120.0,
    ):
        self.name = name or "Antivírus externo"
        self.executable = executable
        self.args = list(args)
        self.clean_codes = tuple(clean_codes)
        self.detect_codes = tuple(detect_codes)
        self.timeout = timeout

    def _problem(self) -> str | None:
        exe = Path(self.executable)
        if not exe.is_absolute():
            return "informe o caminho completo do executável"
        if not exe.is_file() or not os.access(exe, os.X_OK):
            return "executável não encontrado ou sem permissão de execução"
        if not any(PLACEHOLDER in arg for arg in self.args):
            return f"os argumentos precisam conter {PLACEHOLDER}"
        if set(self.clean_codes) & set(self.detect_codes):
            return "um mesmo código não pode significar limpo e detecção"
        return None

    def status(self) -> EngineStatus:
        problem = self._problem()
        if problem:
            return EngineStatus(self.name, False, problem, REQUIREMENTS)
        # The program is not executed just to probe it: that could scan, update or prompt.
        return EngineStatus(self.name, True, f"configurado: {Path(self.executable).name}", REQUIREMENTS)

    def scan(self, handle: BinaryIO, size: int, filename: str, cancel: Event | None = None) -> list[dict[str, str]]:
        raise EngineError("este motor precisa do caminho do arquivo")

    def scan_path(self, path: Path | str, cancel: Event | None = None) -> list[dict[str, str]]:
        problem = self._problem()
        if problem:
            raise EngineError(problem)
        argv = [self.executable] + [arg.replace(PLACEHOLDER, str(path)) for arg in self.args]
        try:
            proc = subprocess.Popen(  # noqa: S603 - argument list, never a shell
                argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace"
            )
        except OSError as exc:
            raise EngineError(f"não foi possível executar o antivírus: {exc}") from exc
        deadline = time.monotonic() + self.timeout
        output = ""
        try:
            while True:
                try:
                    output, _ = proc.communicate(timeout=0.5)
                    break
                except subprocess.TimeoutExpired:
                    if cancel is not None and cancel.is_set():
                        proc.kill()
                        proc.communicate()
                        return []
                    if time.monotonic() > deadline:
                        proc.kill()
                        proc.communicate()
                        raise EngineError(f"o antivírus não terminou em {self.timeout:g} s") from None
        finally:
            if proc.poll() is None:
                proc.kill()
        output = (output or "")[:OUTPUT_LIMIT]
        code = proc.returncode
        if code in self.detect_codes:
            match = _FOUND.search(output)
            signature = match.group(1) if match else f"código de saída {code}"
            safe = re.sub(r"[^\w.\-/ ()]", "?", self.name)[:40]
            return [
                {
                    "rule_id": f"EXTERNAL:{safe}:{signature}",
                    "label": f"Detecção de {self.name}",
                    "explanation": (
                        f"O antivírus {self.name}, executado localmente por você, indicou detecção ({signature}). "
                        "Confirme a origem do arquivo; detecções por assinatura podem ter falsos positivos."
                    ),
                    "engine": "external",
                }
            ]
        if code in self.clean_codes:
            return []
        raise EngineError(f"código de saída inesperado {code}; resultado não confiável")
