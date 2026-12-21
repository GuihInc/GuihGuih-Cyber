"""ClamAV through a local ``clamd`` daemon.

ClamAV is GPL-2.0 software: it is not bundled or linked. The user installs it
and keeps its signatures current (``freshclam``); this module only speaks the
clamd protocol over a Unix socket or a loopback TCP port. Content is streamed
to the local daemon (INSTREAM) and never leaves the machine; non-loopback
addresses are refused.
"""

import ipaddress
import os
import socket
import stat
import struct
import sys
from threading import Event
from typing import BinaryIO

from . import EngineError, EngineStatus

NAME = "ClamAV"
CHUNK = 64 * 1024
DEFAULT_STREAM_LIMIT = 25 * 1024 * 1024  # clamd's default StreamMaxLength
TIMEOUT_SECONDS = 30.0

UNIX_CANDIDATES = (
    "/var/run/clamav/clamd.ctl",
    "/run/clamav/clamd.ctl",
    "/var/run/clamd.scan/clamd.sock",
    "/run/clamd.scan/clamd.sock",
    "/opt/homebrew/var/run/clamd.sock",
    "/usr/local/var/run/clamd.sock",
    "/tmp/clamd.socket",
)
TCP_CANDIDATE = ("127.0.0.1", 3310)

REQUIREMENTS = (
    "ClamAV com o serviço clamd em execução e as assinaturas atualizadas (freshclam). "
    "Linux: pacote clamav-daemon. macOS: brew install clamav. Windows: ClamAV com clamd em 127.0.0.1:3310. "
    "Informe o endereço em Configurações se não for o padrão."
)


def _parse_address(address: str) -> tuple[str, str | tuple[str, int]]:
    """Return ("unix", path) or ("tcp", (host, port)). Only local endpoints are accepted."""
    address = address.strip()
    if address.startswith("unix:"):
        address = address[5:]
    if os.path.isabs(address) or "\\" in address or address.startswith("/"):
        return "unix", address
    host, _, port = address.rpartition(":")
    if not host or not port.isdigit():
        raise EngineError("Endereço do clamd inválido. Use /caminho/do/socket ou 127.0.0.1:3310.")
    host = host.strip("[]")
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host.lower() == "localhost"
    if not loopback:
        raise EngineError("Por segurança, só endereços locais (loopback) são aceitos: os arquivos não podem sair desta máquina.")
    return "tcp", (host, int(port))


class ClamdEngine:
    name = NAME

    def __init__(self, address: str | None = None, stream_limit: int = DEFAULT_STREAM_LIMIT, timeout: float = TIMEOUT_SECONDS):
        self.address = address
        self.stream_limit = stream_limit
        self.timeout = timeout

    # ---- connection -----------------------------------------------------

    def _candidates(self) -> list[tuple[str, str | tuple[str, int]]]:
        if self.address:
            return [_parse_address(self.address)]
        found: list[tuple[str, str | tuple[str, int]]] = []
        if sys.platform != "win32":
            for path in UNIX_CANDIDATES:
                try:
                    if stat.S_ISSOCK(os.stat(path).st_mode):
                        found.append(("unix", path))
                except OSError:
                    continue
        found.append(("tcp", TCP_CANDIDATE))
        return found

    def _connect(self) -> socket.socket:
        errors: list[str] = []
        for kind, target in self._candidates():
            if kind == "unix":
                family = socket.AF_UNIX
            else:
                family = socket.AF_INET6 if ":" in target[0] else socket.AF_INET
            sock = socket.socket(family)
            sock.settimeout(self.timeout)
            try:
                sock.connect(target)
            except OSError as exc:
                sock.close()
                errors.append(f"{target}: {exc}")
                continue
            return sock
        raise EngineError("clamd não encontrado (" + "; ".join(errors) + ")")

    @staticmethod
    def _read_reply(sock: socket.socket) -> str:
        data = b""
        while True:
            piece = sock.recv(4096)
            if not piece:
                break
            data += piece
            if b"\0" in piece or len(data) > 64 * 1024:
                break
        return data.split(b"\0", 1)[0].decode("utf-8", "replace").strip()

    def _command(self, command: bytes) -> str:
        sock = self._connect()
        try:
            sock.sendall(b"z" + command + b"\0")
            return self._read_reply(sock)
        except OSError as exc:
            raise EngineError(f"Falha ao falar com o clamd: {exc}") from exc
        finally:
            sock.close()

    # ---- engine API -----------------------------------------------------

    def status(self) -> EngineStatus:
        try:
            if self._command(b"PING") != "PONG":
                return EngineStatus(NAME, False, "o clamd respondeu de forma inesperada", REQUIREMENTS)
            return EngineStatus(NAME, True, self._command(b"VERSION"), REQUIREMENTS)
        except EngineError as exc:
            return EngineStatus(NAME, False, str(exc), REQUIREMENTS)

    def scan(self, handle: BinaryIO, size: int, filename: str, cancel: Event | None = None) -> list[dict[str, str]]:
        if size > self.stream_limit:
            raise EngineError(f"arquivo maior que o limite do ClamAV ({self.stream_limit // (1024 * 1024)} MiB); não foi analisado pelo ClamAV")
        sock = self._connect()
        try:
            sock.sendall(b"zINSTREAM\0")
            sent = 0
            while chunk := handle.read(CHUNK):
                if cancel is not None and cancel.is_set():
                    return []
                sent += len(chunk)
                if sent > self.stream_limit:
                    raise EngineError("arquivo cresceu além do limite do ClamAV durante a leitura")
                sock.sendall(struct.pack(">I", len(chunk)) + chunk)
            sock.sendall(struct.pack(">I", 0))
            reply = self._read_reply(sock)
        except OSError as exc:
            raise EngineError(f"Falha ao falar com o clamd: {exc}") from exc
        finally:
            sock.close()
        return self._parse(reply)

    @staticmethod
    def _parse(reply: str) -> list[dict[str, str]]:
        # "stream: OK" | "stream: <Signature> FOUND" | "<message> ERROR"
        if reply.endswith(" OK"):
            return []
        if reply.endswith(" FOUND"):
            signature = reply.split(": ", 1)[-1][: -len(" FOUND")].strip()
            return [
                {
                    "rule_id": f"CLAMAV:{signature}",
                    "label": "Assinatura do ClamAV",
                    "explanation": (
                        f"O ClamAV (motor local, assinatura {signature}) reconheceu este conteúdo. "
                        "Confirme a origem do arquivo; a detecção por assinatura pode ter falsos positivos."
                    ),
                    "engine": "clamav",
                }
            ]
        if "size limit exceeded" in reply.lower():
            raise EngineError("o clamd recusou o arquivo por exceder o limite StreamMaxLength dele")
        raise EngineError(f"resposta do clamd: {reply or 'vazia'}")
