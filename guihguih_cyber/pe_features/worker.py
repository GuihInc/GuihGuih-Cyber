"""Child-process loop that parses untrusted PE files, so a hostile file cannot stall or crash the application.

The parent sends the file bytes and waits with a timeout; on timeout or crash it kills this process.
Only the resulting numeric vector (never the file) travels back.
"""

from multiprocessing.connection import Connection


def worker_main(connection: Connection) -> None:
    from . import PEFeatureExtractor

    extractor = PEFeatureExtractor()
    while True:
        try:
            data = connection.recv_bytes()
        except (EOFError, OSError):
            return
        try:
            vector = extractor.feature_vector(data)
            connection.send_bytes(b"\x00" + vector.astype("<f4").tobytes())
        except BaseException as exc:  # RecursionError, MemoryError, parser bugs: report, keep serving
            connection.send_bytes(b"\x01" + type(exc).__name__.encode())
