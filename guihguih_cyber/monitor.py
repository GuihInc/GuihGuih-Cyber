"""Watch only user-selected directories.

Two interchangeable strategies, chosen when the monitor starts and reported
through ``mode`` so the UI never claims more than what is really running:

* ``events``: operating-system notifications through ``watchdog`` (inotify on
  Linux, FSEvents on macOS, ReadDirectoryChangesW on Windows). Low latency and
  no periodic directory walks.
* ``polling``: a periodic directory walk, used when the event backend cannot
  start (missing library, inotify watch limit, unsupported file system).

Both are reactive: they report changes after they happen and never block
execution. Short-lived files can be missed in either mode.
"""

import logging
import os
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

LOGGER = logging.getLogger(__name__)

Stamp = tuple[int, int]

MODE_STOPPED = "stopped"
MODE_EVENTS = "events"
MODE_POLLING = "polling"

# One write usually produces several notifications; report a path once per window.
DEBOUNCE_SECONDS = 0.25


class FolderMonitor:
    def __init__(self, callback, interval: float = 2.0, use_events: bool = True, clock: Callable[[], float] = time.monotonic):
        self.callback = callback
        self.interval = interval  # polling period; unused while in events mode
        self.use_events = use_events
        self._clock = clock
        self._roots: set[Path] = set()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._observer: Any = None
        self._handler: Any = None
        self._lock = threading.Lock()
        self._last_emitted: dict[Path, float] = {}
        # Last observed state per root (polling only). A root appears here only after its
        # baseline was taken, so files that already existed are never reported as new.
        self._known: dict[Path, dict[Path, Stamp]] = {}
        self.mode = MODE_STOPPED
        self.fallback_reason: str | None = None
        self.events_import_failed = False

    @property
    def active(self) -> bool:
        if self._observer is not None:
            return bool(self._observer.is_alive())
        return self._thread is not None and self._thread.is_alive()

    def describe(self) -> str:
        """Honest, user-facing description of what is running."""
        if self.mode == MODE_EVENTS:
            return "eventos do sistema (alterações detectadas quase em tempo real)"
        if self.mode == MODE_POLLING:
            reason = f" — eventos indisponíveis: {self.fallback_reason}" if self.fallback_reason else ""
            return f"polling a cada {self.interval:g} s{reason}"
        return "desligado"

    def add_folder(self, path: Path | str) -> Path:
        root = Path(path).expanduser().resolve(strict=True)
        if not root.is_dir():
            raise ValueError("Monitoramento aceita apenas pastas")
        self._roots.add(root)
        if self._observer is not None:
            self._schedule(root)
        return root

    def start(self):
        if not self._roots:
            raise ValueError("Adicione ao menos uma pasta explicitamente")
        if self.active:
            return
        self._last_emitted.clear()
        self.fallback_reason = None
        if self.use_events and self._start_events():
            return
        self._start_polling()

    def stop(self):
        self._stop.set()
        observer, self._observer = self._observer, None
        if observer is not None:
            try:
                observer.stop()
                observer.join(timeout=5)
            except Exception:
                LOGGER.exception("Erro ao parar o observador de eventos")
        if self._thread:
            self._thread.join(timeout=self.interval + 1)
        self.mode = MODE_STOPPED

    # ---- events backend -------------------------------------------------

    def _start_events(self) -> bool:
        try:
            from watchdog.events import FileSystemEventHandler
            from watchdog.observers import Observer
        except ImportError as exc:
            self.events_import_failed = True
            self.fallback_reason = f"biblioteca watchdog ausente ({exc})"
            return False

        monitor = self

        class Handler(FileSystemEventHandler):
            def on_created(self, event):
                monitor._on_fs_event(event.src_path, event.is_directory)

            def on_modified(self, event):
                monitor._on_fs_event(event.src_path, event.is_directory)

            def on_moved(self, event):
                monitor._on_fs_event(event.dest_path, event.is_directory)

        self._handler = Handler()
        observer = Observer()
        self._observer = observer
        try:
            for root in tuple(self._roots):
                self._schedule(root)
            observer.start()
        except Exception as exc:  # inotify watch/instance limits, unsupported file systems, ...
            LOGGER.warning("Eventos do sistema indisponíveis; usando polling", exc_info=True)
            self.fallback_reason = f"{type(exc).__name__}: {exc}"
            self._observer = None
            try:
                observer.stop()
            except Exception:
                LOGGER.debug("observer.stop() após falha de início", exc_info=True)
            return False
        self._stop.clear()
        self.mode = MODE_EVENTS
        return True

    def _schedule(self, root: Path) -> None:
        self._observer.schedule(self._handler, str(root), recursive=True)

    def _on_fs_event(self, raw_path: str | bytes, is_directory: bool) -> None:
        if is_directory:
            return
        path = Path(os.fsdecode(raw_path))
        try:
            # Same rule as polling: regular files only, never through a symlink.
            if path.is_symlink() or not path.is_file():
                return
        except OSError:
            return
        self._emit(path)

    def _emit(self, path: Path) -> None:
        now = self._clock()
        with self._lock:
            previous = self._last_emitted.get(path)
            if previous is not None and now - previous < DEBOUNCE_SECONDS:
                return
            self._last_emitted[path] = now
            if len(self._last_emitted) > 10_000:
                cutoff = now - DEBOUNCE_SECONDS
                self._last_emitted = {p: t for p, t in self._last_emitted.items() if t >= cutoff}
        self._notify(path)

    # ---- polling backend ------------------------------------------------

    def _start_polling(self) -> None:
        # Take the baseline synchronously so anything created after start() returns is reported.
        self._known = {root: self._snapshot(root) for root in tuple(self._roots)}
        self._stop.clear()
        self.mode = MODE_POLLING
        self._thread = threading.Thread(target=self._poll, daemon=True, name="guih-folder-monitor")
        self._thread.start()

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
