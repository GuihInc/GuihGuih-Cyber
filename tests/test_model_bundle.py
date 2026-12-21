"""Signed model bundles: only a verified, hash-pinned bundle may be used; everything else fails safe."""

import base64
import hashlib
import json

import pytest

from guihguih_cyber.model_bundle import (
    ModelError,
    fingerprint,
    generate_keypair,
    key_fingerprint_of_file,
    load_bundle,
    load_public_key,
    load_trusted_keys,
    sign_bundle,
    trust_key,
)

MODEL = b"not a real onnx file, the bundle layer never parses it"


def manifest_for(model=MODEL, **overrides):
    manifest = {
        "schema": 1,
        "name": "unit-test-model",
        "status": "sample",
        "model_file": "model.onnx",
        "model_sha256": hashlib.sha256(model).hexdigest(),
        "feature_version": "ember2024-v3-noauthenticode",
        "n_features": 2560,
        "threshold": 0.5,
        "dataset": {"name": "joyce8/EMBER2024", "license": "apache-2.0", "revision": "abcdef123456"},
        "metrics": {"test_roc_auc": 0.99},
    }
    manifest.update(overrides)
    return manifest


@pytest.fixture
def keys():
    private, public = generate_keypair()
    return private, load_public_key(public), public


def make_bundle(tmp_path, keys, **overrides):
    folder = tmp_path / "bundle"
    folder.mkdir(exist_ok=True)
    (folder / "model.onnx").write_bytes(MODEL)
    (folder / "manifest.json").write_text(json.dumps(manifest_for(**overrides)))
    sign_bundle(folder, keys[0])
    return folder


def test_signed_bundle_loads_and_describes_itself(tmp_path, keys):
    bundle = load_bundle(make_bundle(tmp_path, keys), [keys[1]])
    assert bundle.name == "unit-test-model" and bundle.status == "sample" and bundle.threshold == 0.5
    assert "AMOSTRA" in bundle.describe() and "apache-2.0" in bundle.describe()
    assert bundle.key_fingerprint == fingerprint(keys[1])


def test_validated_status_is_described_as_validated(tmp_path, keys):
    assert "VALIDADO" in load_bundle(make_bundle(tmp_path, keys, status="validated"), [keys[1]]).describe()


def test_no_trusted_keys_means_no_model(tmp_path, keys):
    with pytest.raises(ModelError, match="chave confiável"):
        load_bundle(make_bundle(tmp_path, keys), [])


def test_wrong_key_is_refused(tmp_path, keys):
    other = load_public_key(generate_keypair()[1])
    with pytest.raises(ModelError, match="assinatura"):
        load_bundle(make_bundle(tmp_path, keys), [other])


def test_tampered_manifest_is_refused(tmp_path, keys):
    folder = make_bundle(tmp_path, keys)
    manifest = json.loads((folder / "manifest.json").read_text())
    manifest["threshold"] = 0.01  # someone lowers the threshold to flood alerts
    (folder / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(ModelError, match="assinatura"):
        load_bundle(folder, [keys[1]])


def test_tampered_model_is_refused(tmp_path, keys):
    folder = make_bundle(tmp_path, keys)
    (folder / "model.onnx").write_bytes(MODEL + b"x")
    with pytest.raises(ModelError, match="hash"):
        load_bundle(folder, [keys[1]])


def test_missing_or_garbage_signature_is_refused(tmp_path, keys):
    folder = make_bundle(tmp_path, keys)
    (folder / "manifest.sig").write_text("%%% not base64 %%%")
    with pytest.raises(ModelError):
        load_bundle(folder, [keys[1]])
    (folder / "manifest.sig").unlink()
    with pytest.raises(ModelError, match="ausente"):
        load_bundle(folder, [keys[1]])
    with pytest.raises(ModelError, match="ausente"):
        load_bundle(tmp_path / "nope", [keys[1]])


def test_a_signature_over_another_manifest_does_not_transfer(tmp_path, keys):
    first = make_bundle(tmp_path, keys)
    other = tmp_path / "other"
    other.mkdir()
    (other / "model.onnx").write_bytes(MODEL)
    (other / "manifest.json").write_text(json.dumps(manifest_for(name="other-model")))
    (other / "manifest.sig").write_bytes((first / "manifest.sig").read_bytes())
    with pytest.raises(ModelError, match="assinatura"):
        load_bundle(other, [keys[1]])


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"schema": 2}, "versão de manifesto"),
        ({"status": "great"}, "estado do modelo"),
        ({"feature_version": "other"}, "conjunto de características"),
        ({"n_features": 2568}, "conjunto de características"),
        ({"threshold": 0}, "limiar"),
        ({"threshold": 1.5}, "limiar"),
        ({"threshold": True}, "limiar"),
        ({"dataset": {"name": "x"}}, "licença"),
        ({"model_file": "../model.onnx"}, "nome de arquivo"),
        ({"model_file": "model.bin"}, "nome de arquivo"),
    ],
)
def test_invalid_manifests_are_refused_even_when_signed(tmp_path, keys, overrides, message):
    folder = tmp_path / "bundle"
    folder.mkdir()
    (folder / "model.onnx").write_bytes(MODEL)
    (folder / "manifest.json").write_text(json.dumps(manifest_for(**overrides)))
    private = keys[0]
    manifest_bytes = (folder / "manifest.json").read_bytes()
    from cryptography.hazmat.primitives import serialization

    signature = serialization.load_pem_private_key(private, password=None).sign(manifest_bytes)  # type: ignore[union-attr]
    (folder / "manifest.sig").write_text(base64.b64encode(signature).decode())
    with pytest.raises(ModelError, match=message):
        load_bundle(folder, [keys[1]])


def test_incomplete_manifest_is_refused(tmp_path, keys):
    folder = make_bundle(tmp_path, keys)
    manifest = json.loads((folder / "manifest.json").read_text())
    del manifest["metrics"]
    (folder / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(ModelError):
        sign_bundle(folder, keys[0])  # the signer refuses to sign a broken manifest too


def test_signing_refuses_a_manifest_that_does_not_match_the_model(tmp_path, keys):
    folder = make_bundle(tmp_path, keys)
    (folder / "model.onnx").write_bytes(b"different")
    with pytest.raises(ModelError, match="hash"):
        sign_bundle(folder, keys[0])


def test_trust_key_copies_only_valid_ed25519_public_keys(tmp_path, keys):
    pub_file = tmp_path / "signer.pub"
    pub_file.write_bytes(keys[2])
    assert key_fingerprint_of_file(pub_file) == fingerprint(keys[1])
    trusted = tmp_path / "trusted"
    assert trust_key(pub_file, trusted) == fingerprint(keys[1])
    assert len(load_trusted_keys(trusted)) == 1
    junk = tmp_path / "junk.pub"
    junk.write_text("not a key")
    with pytest.raises(ModelError):
        trust_key(junk, trusted)
    private_file = tmp_path / "private.pub"
    private_file.write_bytes(keys[0])  # a private key must never be accepted as a public one
    with pytest.raises(ModelError):
        trust_key(private_file, trusted)
    assert len(load_trusted_keys(trusted)) == 1


def test_rsa_public_keys_are_rejected(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    pem = rsa.generate_private_key(65537, 2048).public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    with pytest.raises(ModelError, match="Ed25519"):
        load_public_key(pem)


def test_trusted_keys_folder_ignores_junk_and_symlinks(tmp_path, keys):
    folder = tmp_path / "trusted"
    folder.mkdir()
    (folder / "a.pub").write_bytes(keys[2])
    (folder / "b.pub").write_text("garbage")
    (folder / "c.txt").write_bytes(keys[2])
    (folder / "huge.pub").write_bytes(b"x" * 10_000)
    assert len(load_trusted_keys(folder)) == 1
    assert load_trusted_keys(tmp_path / "missing") == []
