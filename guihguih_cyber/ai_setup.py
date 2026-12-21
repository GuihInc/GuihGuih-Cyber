"""Turning the local AI on with the sample model that ships with the app, and proving the whole pipeline works.

The installers carry the signed SAMPLE bundle and the public key that signed it. Nothing is trusted automatically:
the user sees the key fingerprint and the "sample, not validated" warning and confirms (see desktop.py). After that
the usual checks still apply on every load (signature, hashes, feature version).
"""

import io
import os
import shutil
import sys
import tempfile
from pathlib import Path

from .engines import EngineError
from .engines.ai import LocalAiEngine
from .model_bundle import ModelError, load_bundle, load_trusted_keys, trust_key

BUNDLE_FILES = ("model.onnx", "manifest.json", "manifest.sig")
SAMPLE_KEY = "sample-signer.pub"


def sample_dir() -> Path | None:
    """The folder with the shipped sample bundle (packaged app: ai-sample; source checkout: models/sample)."""
    candidates = []
    if getattr(sys, "frozen", False):
        candidates.append(Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent)) / "ai-sample")
    candidates.append(Path(__file__).resolve().parents[1] / "models" / "sample")
    for folder in candidates:
        if all((folder / name).is_file() and not (folder / name).is_symlink() for name in (*BUNDLE_FILES, SAMPLE_KEY)):
            return folder
    return None


def install_sample(source: Path, bundle_dir: Path, trusted_dir: Path) -> str:
    """Copy the sample into the active folder and trust its key; returns the key fingerprint.

    Call only after the user confirmed the fingerprint. The copy is verified against the trusted key before it
    replaces the active folder, so a damaged copy never overwrites a working model.
    """
    staging = bundle_dir.with_name(bundle_dir.name + ".new")
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True)
    try:
        for name in BUNDLE_FILES:
            shutil.copyfile(source / name, staging / name)
        fingerprint = trust_key(source / SAMPLE_KEY, trusted_dir)
        load_bundle(staging, load_trusted_keys(trusted_dir))
        shutil.rmtree(bundle_dir, ignore_errors=True)
        os.replace(staging, bundle_dir)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return fingerprint


def selftest(source: Path | None = None) -> str:
    """Run the real pipeline (signature check, worker process, feature extraction, ONNX inference) on a synthetic PE.

    Used by the packaged-app startup check on every platform. Raises RuntimeError with the reason on any failure.
    """
    from .pe_features.selftest import minimal_pe

    source = source or sample_dir()
    if source is None:
        raise RuntimeError("pacote de modelo de amostra ausente")
    with tempfile.TemporaryDirectory(prefix="guihguih-ai-selftest-") as directory:
        trusted = Path(directory) / "trusted"
        try:
            trust_key(source / SAMPLE_KEY, trusted)
        except (ModelError, OSError) as exc:
            raise RuntimeError(f"chave de amostra inválida: {exc}") from exc
        engine = LocalAiEngine(source, trusted, timeout_seconds=60.0)
        try:
            status = engine.status()
            if not status.available:
                raise RuntimeError(status.detail)
            pe = minimal_pe()
            scored = engine.score(io.BytesIO(pe), len(pe))
            if scored is None or not 0.0 <= scored[0] <= 1.0:
                raise RuntimeError("a IA não devolveu uma nota válida para o PE sintético")
            return f"nota {scored[0]:.4f} (limiar {scored[1].threshold:.4f})"
        except EngineError as exc:
            raise RuntimeError(str(exc)) from exc
        finally:
            engine.close()
