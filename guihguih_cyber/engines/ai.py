"""Local AI engine (M5): a signed ONNX classifier scoring Windows PE files on this machine.

What it is: a gradient-boosted tree model trained offline on a licensed public dataset (see models/ and
docs/AI.md). What it is not: proof. It returns a statistical risk estimate; findings it raises are never
pre-selected by the sweep, carry the score and the threshold, and say when the model is only a sample.

Safety: the model is loaded only from a bundle whose Ed25519 signature verifies against a key the user
trusts (see model_bundle.py). Untrusted files are parsed in a separate worker process with a timeout.
Anything missing (packages, trusted key, bundle, signature, worker) leaves the engine "unavailable":
it never guesses and never reports a file as clean because the AI could not look at it.
"""

import importlib
import importlib.util
import sys
import threading
from pathlib import Path
from threading import Event
from typing import TYPE_CHECKING, Any, BinaryIO

from ..model_bundle import ModelBundle, ModelError, load_bundle, load_trusted_keys
from . import EngineError, EngineStatus

if TYPE_CHECKING:
    from ..storage import HistoryStore

NAME = "IA local"
REQUIREMENTS = (
    "Instalação a partir do código-fonte com o extra de IA (pip install \".[ai]\": onnxruntime, numpy, pefile; o ONNX Runtime "
    "não existe para macOS Intel) e um pacote de modelo assinado por uma chave em que você confia. Os instaladores desta "
    "versão não incluem a IA."
)
MAX_FILE_BYTES = 64 * 1024 * 1024
EXTRACT_TIMEOUT_SECONDS = 30.0
MIN_PE_BYTES = 64
_PACKAGES = ("onnxruntime", "numpy", "pefile")

_cache_lock = threading.Lock()
_cache: dict[tuple, tuple[ModelBundle, Any]] = {}


def missing_packages() -> list[str]:
    return [name for name in _PACKAGES if importlib.util.find_spec(name) is None]


class _Extractor:
    """One long-lived child process that turns file bytes into a feature vector."""

    def __init__(self, timeout: float, target: Any = None):
        self.timeout = timeout
        self._target = target  # tests only: a stand-in worker; production always uses the real one
        self._process: Any = None
        self._connection: Any = None

    def _start(self) -> None:
        import multiprocessing

        context = multiprocessing.get_context("spawn")
        parent, child = context.Pipe()
        target = self._target or importlib.import_module("guihguih_cyber.pe_features.worker").worker_main
        process = context.Process(target=target, args=(child,), daemon=True)
        process.start()
        child.close()
        self._process, self._connection = process, parent

    def extract(self, data: bytes) -> bytes:
        if self._process is None or not self._process.is_alive():
            self.close()
            self._start()
        try:
            self._connection.send_bytes(data)
            if not self._connection.poll(self.timeout):
                self.close()
                raise EngineError(f"a leitura da estrutura do arquivo passou de {self.timeout:.0f} s e foi interrompida")
            reply = self._connection.recv_bytes()
        except (EOFError, OSError, BrokenPipeError) as exc:
            self.close()
            raise EngineError("o processo de análise do arquivo terminou de forma inesperada") from exc
        if reply[:1] != b"\x00":
            raise EngineError(f"não foi possível extrair características do arquivo ({reply[1:60].decode('ascii', 'replace')})")
        return reply[1:]

    def close(self) -> None:
        if self._process is not None:
            if self._process.is_alive():
                self._process.kill()
            self._process.join(timeout=5)
        if self._connection is not None:
            self._connection.close()
        self._process = self._connection = None


class LocalAiEngine:
    name = NAME

    def __init__(
        self,
        bundle_dir: str | Path,
        trusted_keys_dir: str | Path,
        max_file_bytes: int = MAX_FILE_BYTES,
        timeout_seconds: float = EXTRACT_TIMEOUT_SECONDS,
    ):
        self.bundle_dir = Path(bundle_dir)
        self.trusted_keys_dir = Path(trusted_keys_dir)
        self.max_file_bytes = max_file_bytes
        self._extractor = _Extractor(timeout_seconds)

    def _load(self) -> tuple[ModelBundle, Any]:
        if getattr(sys, "frozen", False):
            raise EngineError("a IA local não está incluída nos instaladores desta versão")
        missing = missing_packages()
        if missing:
            raise EngineError("faltam pacotes: " + ", ".join(missing))
        keys = load_trusted_keys(self.trusted_keys_dir)
        if not keys:
            raise EngineError(f"nenhuma chave de modelo confiável em {self.trusted_keys_dir}")
        try:
            bundle = load_bundle(self.bundle_dir, keys)
        except ModelError as exc:
            raise EngineError(str(exc)) from exc
        signature = (self.bundle_dir.resolve(), bundle.key_fingerprint, bundle.manifest["model_sha256"])
        with _cache_lock:
            if signature in _cache:
                return _cache[signature]
        try:
            ort = importlib.import_module("onnxruntime")
            options = ort.SessionOptions()
            options.intra_op_num_threads = 1
            session = ort.InferenceSession(str(bundle.model_path), options, providers=["CPUExecutionProvider"])
        except Exception as exc:  # corrupt or unsupported model file
            raise EngineError(f"o modelo não pôde ser carregado ({type(exc).__name__})") from exc
        with _cache_lock:
            _cache.clear()
            _cache[signature] = (bundle, session)
        return bundle, session

    def status(self) -> EngineStatus:
        try:
            bundle, _ = self._load()
        except EngineError as exc:
            return EngineStatus(NAME, False, str(exc), REQUIREMENTS)
        return EngineStatus(NAME, True, bundle.describe(), REQUIREMENTS)

    def score(self, handle: BinaryIO, size: int, cancel: Event | None = None) -> tuple[float, ModelBundle] | None:
        """Risk estimate for one file, or None when the file is outside what this model evaluates (not a PE, too small/large)."""
        # Only PE files are evaluated; other formats are simply outside what this model learned.
        if size < MIN_PE_BYTES or size > self.max_file_bytes or handle.read(2) != b"MZ":
            return None
        handle.seek(0)
        if cancel is not None and cancel.is_set():
            return None
        bundle, session = self._load()
        data = handle.read(self.max_file_bytes + 1)
        if len(data) > self.max_file_bytes:
            raise EngineError("arquivo cresceu além do limite durante a leitura")
        numpy = importlib.import_module("numpy")
        vector = numpy.frombuffer(self._extractor.extract(data), dtype="<f4").reshape(1, -1)
        if vector.shape[1] != bundle.manifest["n_features"] or not numpy.isfinite(vector).all():
            raise EngineError("vetor de características inválido")
        return float(session.run(["probabilities"], {"input": vector})[0][0][1]), bundle

    def scan(self, handle: BinaryIO, size: int, filename: str, cancel: Event | None = None) -> list[dict[str, str]]:
        scored = self.score(handle, size, cancel)
        if scored is None:
            return []
        score, bundle = scored
        if score < bundle.threshold:
            return []
        warning = " Este modelo é apenas uma AMOSTRA, não validada para uso real." if bundle.status != "validated" else ""
        return [
            {
                "rule_id": f"AI:{bundle.name}",
                "label": "Modelo de IA local",
                "explanation": (
                    f"O modelo local {bundle.name} estimou risco {score:.3f}, acima do limiar {bundle.threshold:.3f}. É uma estimativa "
                    "estatística treinada com amostras de 2023-2024 e pode errar, sobretudo com software legítimo raro: confira a origem "
                    f"do arquivo antes de agir.{warning}"
                ),
                "engine": "ai",
                "score": f"{score:.4f}",
            }
        ]

    def close(self) -> None:
        self._extractor.close()


def default_dirs(store: "HistoryStore") -> tuple[Path, Path]:
    base = store.path.parent / "models"
    return base / "active", base / "trusted_keys"


def build_ai_engine(store: "HistoryStore") -> LocalAiEngine | None:
    if store.get_preference("ai_enabled", "0") != "1":
        return None
    bundle_dir, trusted = default_dirs(store)
    chosen = (store.get_preference("ai_model_dir", "") or "").strip()
    return LocalAiEngine(chosen or bundle_dir, trusted)
