"""Signed model bundles for the local AI (M5).

A bundle is a folder with ``model.onnx``, ``manifest.json`` and ``manifest.sig`` (Ed25519 over the exact
bytes of manifest.json). The manifest pins the model by SHA-256 and records where the model came from
(dataset, revision, license), the feature set it expects and the measured metrics. A bundle is used only
if its signature verifies against a public key the user placed in the trusted-keys folder; anything else
(missing files, wrong hash, unknown or changed signature, unsupported feature set) is refused and the AI
simply reports itself unavailable. Nothing is ever loaded "best effort".

Trust model: the application ships NO trusted key. Whoever trains a model signs it with their own key and
the user decides to trust that key (the Settings screen shows its fingerprint before copying it).
"""

import base64
import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SCHEMA = 1
SUPPORTED_FEATURE_VERSIONS = {"ember2024-v3-noauthenticode": 2560}
STATUSES = {"sample", "validated"}
MAX_MODEL_BYTES = 200 * 1024 * 1024
MAX_MANIFEST_BYTES = 256 * 1024
MAX_TRUSTED_KEYS = 20
REQUIRED_KEYS = ("schema", "name", "status", "model_file", "model_sha256", "feature_version", "n_features", "threshold", "dataset", "metrics")


class ModelError(RuntimeError):
    """The bundle cannot be trusted or used. The message is meant to be shown to the user."""


@dataclass(frozen=True)
class ModelBundle:
    directory: Path
    manifest: dict[str, Any]
    model_path: Path
    key_fingerprint: str

    @property
    def name(self) -> str:
        return str(self.manifest["name"])

    @property
    def status(self) -> str:
        return str(self.manifest["status"])

    @property
    def threshold(self) -> float:
        return float(self.manifest["threshold"])

    def describe(self) -> str:
        dataset = self.manifest["dataset"]
        label = "VALIDADO" if self.status == "validated" else "AMOSTRA, NÃO validado"
        return (
            f"{self.name} · {label} · limiar {self.threshold:.4f} · dados: {dataset.get('name')} "
            f"({dataset.get('license')}, revisão {str(dataset.get('revision', ''))[:8]}) · chave {self.key_fingerprint[:16]}"
        )


def fingerprint(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()


def generate_keypair() -> tuple[bytes, bytes]:
    """Return (private PEM, public PEM). The private key must stay with whoever signs models."""
    private = Ed25519PrivateKey.generate()
    return (
        private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
        private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo),
    )


def load_public_key(pem: bytes) -> Ed25519PublicKey:
    try:
        key = serialization.load_pem_public_key(pem)
    except (ValueError, TypeError) as exc:
        raise ModelError("arquivo de chave pública inválido") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise ModelError("só chaves públicas Ed25519 são aceitas")
    return key


def load_trusted_keys(directory: Path | str) -> list[Ed25519PublicKey]:
    folder = Path(directory)
    keys: list[Ed25519PublicKey] = []
    if not folder.is_dir():
        return keys
    for path in sorted(folder.glob("*.pub"))[:MAX_TRUSTED_KEYS]:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 4096:
            continue
        try:
            keys.append(load_public_key(path.read_bytes()))
        except ModelError:
            continue
    return keys


def trust_key(public_key_file: Path | str, trusted_dir: Path | str) -> str:
    """Copy a validated public key into the trusted folder (call only after the user confirmed its fingerprint)."""
    source = Path(public_key_file)
    if source.stat().st_size > 4096:
        raise ModelError("arquivo grande demais para ser uma chave pública")
    pem = source.read_bytes()
    key = load_public_key(pem)
    fp = fingerprint(key)
    target = Path(trusted_dir)
    target.mkdir(parents=True, exist_ok=True)
    (target / f"{fp[:32]}.pub").write_bytes(pem)
    return fp


def key_fingerprint_of_file(public_key_file: Path | str) -> str:
    path = Path(public_key_file)
    if path.stat().st_size > 4096:
        raise ModelError("arquivo grande demais para ser uma chave pública")
    return fingerprint(load_public_key(path.read_bytes()))


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def sign_bundle(directory: Path | str, private_pem: bytes) -> str:
    """Write manifest.sig for a bundle after checking that the manifest matches model.onnx. Returns the key fingerprint."""
    folder = Path(directory)
    manifest_bytes = (folder / "manifest.json").read_bytes()
    manifest = json.loads(manifest_bytes)
    _validate_manifest(manifest, folder)
    private = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(private, Ed25519PrivateKey):
        raise ModelError("a chave privada precisa ser Ed25519")
    (folder / "manifest.sig").write_text(base64.b64encode(private.sign(manifest_bytes)).decode() + "\n")
    return fingerprint(private.public_key())


def _validate_manifest(manifest: Any, folder: Path) -> Path:
    if not isinstance(manifest, dict) or any(key not in manifest for key in REQUIRED_KEYS):
        raise ModelError("manifest.json incompleto")
    if manifest["schema"] != SCHEMA:
        raise ModelError(f"versão de manifesto não suportada ({manifest['schema']})")
    if manifest["status"] not in STATUSES:
        raise ModelError("estado do modelo inválido")
    expected_dim = SUPPORTED_FEATURE_VERSIONS.get(str(manifest["feature_version"]))
    if expected_dim is None or manifest["n_features"] != expected_dim:
        raise ModelError("o modelo espera um conjunto de características que esta versão não calcula")
    threshold = manifest["threshold"]
    if not isinstance(threshold, int | float) or isinstance(threshold, bool) or not 0 < threshold < 1:
        raise ModelError("limiar do modelo inválido")
    if not isinstance(manifest["dataset"], dict) or not manifest["dataset"].get("license") or not manifest["dataset"].get("name"):
        raise ModelError("o manifesto precisa registrar a origem e a licença dos dados")
    model_name = str(manifest["model_file"])
    if model_name != Path(model_name).name or not model_name.endswith(".onnx"):
        raise ModelError("nome de arquivo de modelo inválido")
    model_path = folder / model_name
    if model_path.is_symlink() or not model_path.is_file():
        raise ModelError("arquivo do modelo não encontrado")
    if model_path.stat().st_size > MAX_MODEL_BYTES:
        raise ModelError("arquivo do modelo grande demais")
    if _sha256_file(model_path) != manifest["model_sha256"]:
        raise ModelError("o modelo não confere com o hash do manifesto")
    return model_path


def load_bundle(directory: Path | str, trusted_keys: Iterable[Ed25519PublicKey]) -> ModelBundle:
    folder = Path(directory)
    manifest_path, signature_path = folder / "manifest.json", folder / "manifest.sig"
    if not folder.is_dir() or not manifest_path.is_file() or not signature_path.is_file():
        raise ModelError("pacote de modelo ausente ou sem manifest.json/manifest.sig")
    if manifest_path.is_symlink() or signature_path.is_symlink() or manifest_path.stat().st_size > MAX_MANIFEST_BYTES:
        raise ModelError("manifesto recusado")
    manifest_bytes = manifest_path.read_bytes()
    try:
        signature = base64.b64decode(signature_path.read_text().strip(), validate=True)
    except ValueError as exc:
        raise ModelError("assinatura ilegível") from exc
    signer = None
    for key in trusted_keys:
        try:
            key.verify(signature, manifest_bytes)
            signer = key
            break
        except InvalidSignature:
            continue
    if signer is None:
        raise ModelError("a assinatura não confere com nenhuma chave confiável; o modelo não será usado")
    try:
        manifest = json.loads(manifest_bytes)
    except ValueError as exc:
        raise ModelError("manifest.json ilegível") from exc
    model_path = _validate_manifest(manifest, folder)
    return ModelBundle(folder, manifest, model_path, fingerprint(signer))
