"""Watch only user-selected directories by polling; no OS event hooks are used.

Polling can miss short-lived files and operations that happen between two
passes, so this is reactive monitoring, never pre-execution blocking.
"""

import logging
import threading
from pathlib import Path

LOGGER = logging.getLogger(__name__)

Stamp = tuple[int, int]


class FolderMonitor:
    def __init__(self, callback, interval: float = 2.0):
        self.callback = callback
        self.interval = interval
        self._roots: set[Path] = set()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        # Last observed state per root. A root only appears here after its
        # baseline was taken, so files that already existed are never reported
        # as new.
        self._known: dict[Path, dict[Path, Stamp]] = {}

    @property
    def active(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def add_folder(self, path: Path | str) -> Path:
        root = Path(path).expanduser().resolve(strict=True)
        if not root.is_dir():
            raise ValueError("Monitoramento aceita apenas pastas")
        self._roots.add(root)
        return root

    def start(self):
        if not self._roots:
            raise ValueError("Adicione ao menos uma pasta explicitamente")
        if self.active:
            return
        # Take the baseline synchronously so anything created after start()
        # returns is reported.
        self._known = {root: self._snapshot(root) for root in tuple(self._roots)}
        self._stop.clear()
        self._thread = threading.Thread(target=self._poll, daemon=True, name="guih-folder-monitor")
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=self.interval + 1)

    @staticmethod
    def _snapshot(root: Path) -> dict[Path, Stamp]:
        """Return {file: (size, mtime_ns)} for regular, non-symlink files under root."""
        current: dict[Path, Stamp] = {}
        try:
            for path in root.rglob("*"):
                try:
                    if path.is_symlink() or not path.is_file():
                        continue
                    st = path.stat(follow_symlinks=False)
                except OSError:
                    continue
                current[path] = (st.st_size, st.st_mtime_ns)
        except OSError:
            LOGGER.warning("Falha ao listar a pasta monitorada", exc_info=True)
        return current

    def _poll(self):
        while not self._stop.is_set():
            for root in tuple(self._roots):
                current = self._snapshot(root)
                previous = self._known.get(root)
                # Replacing the whole snapshot also drops deleted files, so
                # memory stays proportional to what exists on disk.
                self._known[root] = current
                if previous is None:
                    # Folder added while running: baseline only, no events.
                    continue
                for path, stamp in current.items():
                    if previous.get(path) != stamp:  # new or modified
                        self._notify(path)
            self._stop.wait(self.interval)

    def _notify(self, path: Path):
        # A failing callback must not kill the monitoring thread.
        try:
            self.callback(path)
        except Exception:
            LOGGER.exception("Erro no callback do monitor de pastas")
