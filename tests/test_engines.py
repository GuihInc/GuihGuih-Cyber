"""M3: the ClamAV (clamd) connector and its integration with the scanner.

Protocol tests run against a fake clamd on loopback, so they need no ClamAV.
The real-clamd test uses a synthetic signature and is skipped unless the
`clamd` binary exists (CI sets GUIHGUIH_REQUIRE_CLAMD=1 to fail instead).
"""

import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from guihguih_cyber.engines import EngineError, EngineStatus, build_engines
from guihguih_cyber.engines.clamav import ClamdEngine
from guihguih_cyber.scanner import scan_path
from guihguih_cyber.storage import HistoryStore

MARKER = b"GUIHGUIH-SYNTHETIC-TEST-MARKER-0001"


class FakeClamd:
    """Minimal clamd over loopback TCP. `verdict` decides the INSTREAM answer."""

    def __init__(self, verdict="stream: OK", ping="PONG", drop=False):
        self.verdict = verdict
        self.ping = ping
        self.drop = drop
        self.received = bytearray()
        self.commands: list[bytes] = []
        self.server = socket.socket()
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(8)
        self.port = self.server.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    @property
    def address(self):
        return f"127.0.0.1:{self.port}"

    def _serve(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        with conn:
            command = b""
            while not command.endswith(b"\0"):
                piece = conn.recv(1)
                if not piece:
                    return
                command += piece
            self.commands.append(command)
            if command == b"zPING\0":
                conn.sendall(self.ping.encode() + b"\0")
            elif command == b"zVERSION\0":
                conn.sendall(b"ClamAV 9.9.9-fake/1/Mon\0")
            elif command == b"zINSTREAM\0":
                while True:
                    header = self._exact(conn, 4)
                    if header is None:
                        return
                    (length,) = struct.unpack(">I", header)
                    if length == 0:
                        break
                    data = self._exact(conn, length)
                    if data is None:
                        return
                    self.received += data
                if self.drop:
                    return
                conn.sendall(self.verdict.encode() + b"\0")

    @staticmethod
    def _exact(conn, count):
        data = b""
        while len(data) < count:
            piece = conn.recv(count - len(data))
            if not piece:
                return None
            data += piece
        return data

    def close(self):
        self.server.close()


@pytest.fixture
def fake():
    servers = []

    def make(**kwargs):
        server = FakeClamd(**kwargs)
        servers.append(server)
        return server

    yield make
    for server in servers:
        server.close()


def test_status_reports_version(fake):
    server = fake()
    status = ClamdEngine(address=server.address).status()
    assert status.available and "ClamAV 9.9.9-fake" in status.detail
    assert "clamd" in status.requirements


def test_status_unavailable_when_nothing_listens():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    status = ClamdEngine(address=f"127.0.0.1:{port}").status()
    assert not status.available and "clamd" in status.detail


def test_status_unexpected_ping_reply(fake):
    server = fake(ping="WHAT")
    assert not ClamdEngine(address=server.address).status().available


@pytest.mark.parametrize("address", ["10.0.0.5:3310", "example.com:3310", "8.8.8.8:3310", "garbage"])
def test_non_loopback_or_invalid_addresses_are_refused(address):
    status = ClamdEngine(address=address).status()
    assert not status.available
    assert "loopback" in status.detail or "inválido" in status.detail


def test_scan_streams_exact_content_and_returns_clean(fake, tmp_path):
    server = fake()
    payload = os.urandom(200_000)
    path = tmp_path / "a.bin"
    path.write_bytes(payload)
    with path.open("rb") as handle:
        assert ClamdEngine(address=server.address).scan(handle, len(payload), "a.bin") == []
    assert bytes(server.received) == payload


def test_scan_maps_found_to_finding(fake, tmp_path):
    server = fake(verdict="stream: Win.Test.Synthetic-1 FOUND")
    path = tmp_path / "a.bin"
    path.write_bytes(b"x")
    with path.open("rb") as handle:
        findings = ClamdEngine(address=server.address).scan(handle, 1, "a.bin")
    assert [f["rule_id"] for f in findings] == ["CLAMAV:Win.Test.Synthetic-1"]
    assert findings[0]["engine"] == "clamav"


@pytest.mark.parametrize("verdict", ["INSTREAM size limit exceeded. ERROR", "stream: Something went wrong ERROR", ""])
def test_scan_errors_are_never_clean(fake, tmp_path, verdict):
    server = fake(verdict=verdict)
    path = tmp_path / "a.bin"
    path.write_bytes(b"x")
    with path.open("rb") as handle, pytest.raises(EngineError):
        ClamdEngine(address=server.address).scan(handle, 1, "a.bin")


def test_scan_refuses_files_over_limit_without_connecting(tmp_path):
    path = tmp_path / "big"
    path.write_bytes(b"x" * 100)
    with path.open("rb") as handle, pytest.raises(EngineError, match="limite"):
        ClamdEngine(address="127.0.0.1:9", stream_limit=10).scan(handle, 100, "big")


def test_scan_connection_dropped_is_an_error(fake, tmp_path):
    server = fake(drop=True)
    path = tmp_path / "a.bin"
    path.write_bytes(b"x")
    with path.open("rb") as handle, pytest.raises(EngineError):
        ClamdEngine(address=server.address).scan(handle, 1, "a.bin")


def test_scan_honors_cancel(fake, tmp_path):
    server = fake()
    path = tmp_path / "a.bin"
    path.write_bytes(b"x" * 10)
    cancel = threading.Event()
    cancel.set()
    with path.open("rb") as handle:
        assert ClamdEngine(address=server.address).scan(handle, 10, "a.bin", cancel) == []


# ---- scanner integration with stub engines ---------------------------------


class StubEngine:
    def __init__(self, name="stub", available=True, findings=(), error=None, detail="1.0"):
        self.name = name
        self._available = available
        self._findings = list(findings)
        self._error = error
        self._detail = detail
        self.calls = 0

    def status(self):
        return EngineStatus(self.name, self._available, self._detail, "nenhum")

    def scan(self, handle, size, filename, cancel=None):
        self.calls += 1
        assert handle.tell() == 0  # the scanner rewound the handle
        if self._error:
            raise EngineError(self._error)
        return list(self._findings)


def one_file(tmp_path, data=b"hello"):
    path = tmp_path / "f.txt"
    path.write_bytes(data)
    return path


def test_engine_finding_is_merged_with_hash(tmp_path):
    finding = {"rule_id": "STUB:1", "label": "x", "explanation": "y", "engine": "stub"}
    engine = StubEngine(findings=[finding])
    report = scan_path(one_file(tmp_path), engines=[engine])
    item = report["files"][0]
    assert item["status"] == "finding" and item["findings"] == [finding]
    assert item["sha256"] and report["finding_count"] == 1
    assert report["engines_used"] == ["stub"]


def test_engine_failure_makes_file_incomplete_not_clean(tmp_path):
    report = scan_path(one_file(tmp_path), engines=[StubEngine(error="timeout")])
    item = report["files"][0]
    assert item["status"] == "incomplete" and "stub: timeout" in item["error"]
    assert report["incomplete_count"] == 1 and report["error_count"] == 0


def test_engine_failure_does_not_hide_a_builtin_rule_finding(tmp_path):
    path = one_file(tmp_path, b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    report = scan_path(path, engines=[StubEngine(error="boom")])
    assert report["files"][0]["status"] == "finding"


def test_unexpected_engine_exception_is_contained(tmp_path):
    class Broken(StubEngine):
        def scan(self, *a, **k):
            raise RuntimeError("bug")

    report = scan_path(one_file(tmp_path), engines=[Broken()])
    assert report["files"][0]["status"] == "incomplete"
    assert "RuntimeError" in report["files"][0]["error"]


def test_unavailable_engine_is_skipped_and_reported(tmp_path):
    engine = StubEngine(available=False, detail="clamd não encontrado")
    report = scan_path(one_file(tmp_path), engines=[engine])
    assert engine.calls == 0
    assert report["files"][0]["status"] == "clean_by_rules"
    assert report["engines_used"] == []
    assert any("indisponível" in n and "clamd não encontrado" in n for n in report["engine_notes"])


def test_no_engines_by_default(tmp_path):
    report = scan_path(one_file(tmp_path))
    assert report["engines_used"] == [] and report["engine_notes"] == [] and report["incomplete_count"] == 0


def test_build_engines_is_opt_in(tmp_path):
    store = HistoryStore(tmp_path / "h.sqlite3")
    assert build_engines(store) == []
    store.set_preference("clamav_enabled", "1")
    store.set_preference("clamd_address", "127.0.0.1:3310")
    engines = build_engines(store)
    assert len(engines) == 1 and engines[0].name == "ClamAV"


def test_scan_with_fake_clamd_end_to_end(fake, tmp_path):
    server = fake(verdict="stream: Test.Sig FOUND")
    report = scan_path(one_file(tmp_path), engines=[ClamdEngine(address=server.address)])
    assert report["files"][0]["findings"][0]["rule_id"] == "CLAMAV:Test.Sig"
    assert report["engines_used"] == ["ClamAV"]


# ---- real clamd (synthetic signature, no malware) ----------------------------


@pytest.fixture(scope="module")
def real_clamd(tmp_path_factory):
    binary = shutil.which("clamd") or shutil.which("clamd", path="/usr/sbin:/usr/local/sbin")
    if not binary or sys.platform == "win32":
        if os.environ.get("GUIHGUIH_REQUIRE_CLAMD"):
            pytest.fail("clamd não instalado, mas GUIHGUIH_REQUIRE_CLAMD=1")
        pytest.skip("clamd não instalado")
    base = tmp_path_factory.mktemp("clamd")
    db = base / "db"
    db.mkdir()
    (db / "guihguih-test.ndb").write_text(f"GuihGuih.Test.Synthetic:0:*:{MARKER.hex()}\n")
    sock_path = base / "clamd.sock"
    conf = base / "clamd.conf"
    conf.write_text(
        f"DatabaseDirectory {db}\nLocalSocket {sock_path}\nForeground yes\nAllowAllMatchScan yes\n"
        f"LogFile {base / 'clamd.log'}\nPidFile {base / 'clamd.pid'}\n" + ("User root\n" if os.geteuid() == 0 else "")
    )
    proc = subprocess.Popen([binary, "-c", str(conf)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        engine = ClamdEngine(address=str(sock_path))
        for _ in range(120):
            if proc.poll() is not None:
                pytest.fail("clamd encerrou ao iniciar")
            if engine.status().available:
                break
            time.sleep(0.5)
        else:
            pytest.fail("clamd não ficou pronto")
        yield engine
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_real_clamd_detects_synthetic_signature_and_passes_clean(real_clamd, tmp_path):
    bad = tmp_path / "bad.bin"
    bad.write_bytes(b"prefix " + MARKER + b" suffix")
    good = tmp_path / "good.bin"
    good.write_bytes(b"nothing to see here")
    report = scan_path(tmp_path, engines=[real_clamd])
    by_name = {Path(f["path"]).name: f for f in report["files"]}
    assert by_name["bad.bin"]["status"] == "finding"
    assert by_name["bad.bin"]["findings"][0]["rule_id"] == "CLAMAV:GuihGuih.Test.Synthetic.UNOFFICIAL"
    assert by_name["good.bin"]["status"] == "clean_by_rules"
    assert report["engines_used"] == ["ClamAV"]
