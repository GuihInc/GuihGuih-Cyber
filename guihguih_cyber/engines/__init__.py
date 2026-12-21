"""Optional signature engines (M3).

Engines are separate programs or libraries the user installs and enables; the
application never downloads signatures or sends file content outside the
machine. Each engine reports whether it is available and why not, so the UI
can state the real situation instead of implying protection that is not there.
"""

from dataclasses import dataclass
from threading import Event
from typing import TYPE_CHECKING, BinaryIO, Protocol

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


def build_engines(store: "HistoryStore") -> list[Engine]:
    """Engines the user enabled in Settings (none by default)."""
    from .clamav import ClamdEngine

    engines: list[Engine] = []
    if store.get_preference("clamav_enabled", "0") == "1":
        engines.append(ClamdEngine(address=store.get_preference("clamd_address", "") or None))
    return engines
