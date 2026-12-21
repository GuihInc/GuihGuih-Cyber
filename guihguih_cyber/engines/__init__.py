"""Optional signature engines (M3).

Engines are separate programs or libraries the user installs and enables; the
application never downloads signatures or sends file content outside the
machine. Each engine reports whether it is available and why not, so the UI
can state the real situation instead of implying protection that is not there.
"""

from dataclasses import dataclass
from pathlib import Path
from threading import Event
from typing import TYPE_CHECKING, BinaryIO, Protocol, runtime_checkable

if TYPE_CHECKING:
    from ..storage import HistoryStore


class EngineError(RuntimeError):
    """An engine could not finish scanning one file. The file must not be reported as clean."""


@dataclass(frozen=True)
class EngineStatus:
    name: str
    available: bool
    detail: str  # version when available, otherwise the reason it is not
    requirements: str


class Engine(Protocol):
    name: str

    def status(self) -> EngineStatus: ...

    def scan(self, handle: BinaryIO, size: int, filename: str, cancel: Event | None = None) -> list[dict[str, str]]:
        """Scan an already-open regular file (positioned at 0). Raise EngineError on failure."""
        ...


@runtime_checkable
class PathEngine(Protocol):
    """Engines (external command-line scanners) that need the file's path, not an open handle."""

    needs_path: bool

    def scan_path(self, path: Path | str, cancel: Event | None = None) -> list[dict[str, str]]: ...


def build_engines(store: "HistoryStore") -> list[Engine]:
    """Engines the user enabled in Settings (none by default)."""
    from .clamav import ClamdEngine

    engines: list[Engine] = []
    if store.get_preference("clamav_enabled", "0") == "1":
        engines.append(ClamdEngine(address=store.get_preference("clamd_address", "") or None))
    if store.get_preference("external_av_enabled", "0") == "1":
        from .external import ExternalCliEngine, parse_codes, split_args

        try:
            engines.append(
                ExternalCliEngine(
                    store.get_preference("external_av_name", "") or "Antivírus externo",
                    store.get_preference("external_av_path", "") or "",
                    split_args(store.get_preference("external_av_args", "") or ""),
                    parse_codes(store.get_preference("external_av_clean", "0") or "0"),
                    parse_codes(store.get_preference("external_av_detect", "1") or "1"),
                )
            )
        except ValueError:
            pass  # unreadable saved settings: the engine stays off rather than guessing
    from .ai import build_ai_engine
    from .yara import build_yara_engine

    yara = build_yara_engine(store)
    if yara is not None:
        engines.append(yara)
    ai = build_ai_engine(store)
    if ai is not None:
        engines.append(ai)
    return engines
