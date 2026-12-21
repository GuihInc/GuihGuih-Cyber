"""Optional YARA-X engine (M3, slice 2): the user's own rule packs, checked offline.

Rules never come from the application. The user points to a folder; each sub-folder is a pack with a
``pack.json`` manifest (name, version, SPDX license, source). A pack is refused when it has no valid
manifest or when its license is not on the allowlist (permissive licenses by default, editable in
Settings), so copyleft or non-commercial rule sets are not loaded by accident. The license text is
the pack author's claim: the application checks that one is declared and allowed, it cannot prove it.

Files are scanned in memory (size-capped) with a per-file timeout; ``include`` stays disabled so a
rule file cannot read other files. Nothing is downloaded or sent anywhere.
"""

import json
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from threading import Event
from typing import TYPE_CHECKING, Any, BinaryIO

from . import EngineError, EngineStatus

if TYPE_CHECKING:
    from ..storage import HistoryStore

NAME = "YARA-X"
REQUIREMENTS = (
    "Pacote Python yara-x (macOS 14 ou mais novo) e uma pasta de regras sua, com um pacote por subpasta "
    "contendo pack.json (name, version, license SPDX) e arquivos .yar/.yara."
)
DEFAULT_LICENSES = frozenset({"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "CC0-1.0", "DRL-1.1", "MPL-2.0"})
DEFAULT_MAX_FILE_BYTES = 25 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 10
MAX_RULE_FILES = 500
MAX_RULE_FILE_BYTES = 2 * 1024 * 1024
MAX_RULE_TOTAL_BYTES = 20 * 1024 * 1024
RULE_SUFFIXES = {".yar", ".yara"}


@dataclass
class PackInfo:
    name: str
    version: str
    license: str
    source: str
    rules: int = 0


@dataclass
class LoadedRules:
    rules: Any  # yara_x.Rules
    packs: list[PackInfo] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)  # one human-readable line per refused pack/file


def license_allowed(expression: str, allowed: frozenset[str]) -> bool:
    """SPDX expression check without parentheses: ``A AND B`` needs all, ``A OR B`` needs any."""
    expression = expression.strip()
    if not expression or "(" in expression or ")" in expression:
        return False
    lowered = {a.lower() for a in allowed}
    return all(any(alt.strip().lower() in lowered for alt in part.split(" OR ")) for part in expression.split(" AND "))


def parse_license_list(raw: str | None) -> frozenset[str]:
    items = [p.strip() for p in (raw or "").replace(";", ",").split(",") if p.strip()]
    return frozenset(items) if items else DEFAULT_LICENSES


def _clean(text: Any, limit: int = 200) -> str:
    """Rule metadata is untrusted text: drop control characters and cap the length."""
    return re.sub(r"[\x00-\x1f\x7f]", " ", str(text))[:limit].strip()


def _read_manifest(pack_dir: Path) -> tuple[PackInfo | None, str | None]:
    manifest = pack_dir / "pack.json"
    if manifest.is_symlink() or not manifest.is_file():
        return None, f"{pack_dir.name}: sem pack.json (nome, versão, licença)"
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, f"{pack_dir.name}: pack.json ilegível"
    if not isinstance(data, dict):
        return None, f"{pack_dir.name}: pack.json inválido"
    fields = {k: _clean(data.get(k, ""), 120) for k in ("name", "version", "license", "source")}
    if not (fields["name"] and fields["version"] and fields["license"]):
        return None, f"{pack_dir.name}: pack.json precisa de name, version e license"
    return PackInfo(fields["name"], fields["version"], fields["license"], fields["source"]), None


def load_rules(rules_dir: Path | str, allowed_licenses: frozenset[str] = DEFAULT_LICENSES) -> LoadedRules:
    import yara_x  # may raise ImportError/OSError: the caller reports "unavailable"

    root = Path(rules_dir).expanduser()
    compiler = yara_x.Compiler()  # includes stay disabled
    packs: list[PackInfo] = []
    refused: list[str] = []
    total_bytes = 0
    files_seen = 0
    if not root.is_dir():
        raise EngineError(f"pasta de regras não encontrada: {root}")
    for pack_dir in sorted(p for p in root.iterdir() if p.is_dir() and not p.is_symlink()):
        info, problem = _read_manifest(pack_dir)
        if info is None:
            refused.append(problem or pack_dir.name)
            continue
        if not license_allowed(info.license, allowed_licenses):
            refused.append(f"{info.name}: licença '{info.license}' não está na lista permitida")
            continue
        compiler.new_namespace(re.sub(r"[^A-Za-z0-9_]", "_", info.name)[:60] or "pack")
        for path in sorted(pack_dir.rglob("*")):
            if path.suffix.lower() not in RULE_SUFFIXES or path.is_symlink() or not path.is_file():
                continue
            files_seen += 1
            size = path.stat().st_size
            if files_seen > MAX_RULE_FILES or size > MAX_RULE_FILE_BYTES or total_bytes + size > MAX_RULE_TOTAL_BYTES:
                refused.append(f"{info.name}/{path.name}: limite de tamanho/quantidade de regras excedido")
                continue
            total_bytes += size
            try:
                compiler.add_source(path.read_text(encoding="utf-8"), origin=str(path.relative_to(root)))
            except (yara_x.CompileError, UnicodeDecodeError, OSError) as exc:
                refused.append(f"{info.name}/{path.name}: não compilou ({_clean(str(exc).splitlines()[0] if str(exc) else type(exc).__name__, 100)})")
        packs.append(info)
    rules = compiler.build()
    counts: dict[str, int] = {}
    for rule in rules:
        counts[rule.namespace] = counts.get(rule.namespace, 0) + 1
    for info in packs:
        info.rules = counts.get(re.sub(r"[^A-Za-z0-9_]", "_", info.name)[:60] or "pack", 0)
    return LoadedRules(rules, packs, refused)


_cache_lock = threading.Lock()
_cache: tuple[Any, LoadedRules] | None = None


def _signature(rules_dir: Path, licenses: frozenset[str]) -> tuple:
    entries = []
    for path in sorted(rules_dir.rglob("*")) if rules_dir.is_dir() else []:
        if path.is_file() and (path.suffix.lower() in RULE_SUFFIXES or path.name == "pack.json"):
            info = path.stat()
            entries.append((str(path), info.st_mtime_ns, info.st_size))
    return (str(rules_dir), tuple(sorted(licenses)), tuple(entries))


class YaraEngine:
    name = NAME

    def __init__(
        self,
        rules_dir: str | Path,
        allowed_licenses: frozenset[str] = DEFAULT_LICENSES,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    ):
        self.rules_dir = Path(rules_dir).expanduser()
        self.allowed_licenses = allowed_licenses
        self.max_file_bytes = max_file_bytes
        self.timeout_seconds = timeout_seconds

    def _loaded(self) -> LoadedRules:
        global _cache
        key = _signature(self.rules_dir, self.allowed_licenses)
        with _cache_lock:
            if _cache is not None and _cache[0] == key:
                return _cache[1]
        loaded = load_rules(self.rules_dir, self.allowed_licenses)
        with _cache_lock:
            _cache = (key, loaded)
        return loaded

    def status(self) -> EngineStatus:
        try:
            loaded = self._loaded()
        except ImportError as exc:
            return EngineStatus(NAME, False, f"yara-x não está instalado ou não carrega neste sistema ({type(exc).__name__})", REQUIREMENTS)
        except EngineError as exc:
            return EngineStatus(NAME, False, str(exc), REQUIREMENTS)
        except Exception as exc:  # a broken rule set must not break scanning
            return EngineStatus(NAME, False, f"não foi possível carregar as regras ({type(exc).__name__})", REQUIREMENTS)
        total = sum(p.rules for p in loaded.packs)
        refused = ("; recusados: " + "; ".join(loaded.refused)) if loaded.refused else ""
        if total == 0:
            return EngineStatus(NAME, False, f"nenhuma regra válida em {self.rules_dir}{refused}", REQUIREMENTS)
        packs = ", ".join(f"{p.name} {p.version} ({p.license}, {p.rules} regras)" for p in loaded.packs if p.rules)
        return EngineStatus(NAME, True, f"{total} regras · {packs}{refused}", REQUIREMENTS)

    def scan(self, handle: BinaryIO, size: int, filename: str, cancel: Event | None = None) -> list[dict[str, str]]:
        import yara_x

        if size > self.max_file_bytes:
            raise EngineError(f"arquivo maior que o limite do YARA-X ({self.max_file_bytes // (1024 * 1024)} MiB); não foi analisado pelo YARA-X")
        if cancel is not None and cancel.is_set():
            return []
        data = handle.read(self.max_file_bytes + 1)
        if len(data) > self.max_file_bytes:
            raise EngineError("arquivo cresceu além do limite do YARA-X durante a leitura")
        scanner = yara_x.Scanner(self._loaded().rules)
        scanner.set_timeout(self.timeout_seconds)
        try:
            matches = scanner.scan(data).matching_rules
        except yara_x.TimeoutError as exc:
            raise EngineError(f"tempo esgotado ({self.timeout_seconds} s) nas regras YARA-X") from exc
        except yara_x.ScanError as exc:
            raise EngineError(f"falha do YARA-X: {_clean(exc, 100)}") from exc
        findings = []
        for match in matches:
            meta = dict(match.metadata)
            description = _clean(meta.get("description", ""), 160)
            findings.append(
                {
                    "rule_id": f"YARA:{_clean(match.namespace, 60)}/{_clean(match.identifier, 80)}",
                    "label": "Regra YARA-X",
                    "explanation": (
                        f"A regra {_clean(match.identifier, 80)} do pacote {_clean(match.namespace, 60)} (YARA-X, regras suas) casou com este conteúdo"
                        + (f": {description}" if description else "")
                        + ". Regras de terceiros podem gerar falsos positivos; confira a origem do arquivo."
                    ),
                    "engine": "yara",
                }
            )
        return findings


def build_yara_engine(store: "HistoryStore") -> YaraEngine | None:
    if store.get_preference("yara_enabled", "0") != "1":
        return None
    directory = (store.get_preference("yara_rules_dir", "") or "").strip()
    if not directory:
        return None
    return YaraEngine(directory, parse_license_list(store.get_preference("yara_allowed_licenses", "")))
