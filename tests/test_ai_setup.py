"""Installing the shipped sample model and the end-to-end self test used by the packaged-app startup check."""

import os

import pytest

if os.environ.get("GUIHGUIH_REQUIRE_AI") != "1":
    pytest.importorskip("onnxruntime")
pytest.importorskip("pefile")

from guihguih_cyber.ai_setup import BUNDLE_FILES, SAMPLE_KEY, install_sample, sample_dir, selftest  # noqa: E402
from guihguih_cyber.engines.ai import LocalAiEngine  # noqa: E402
from guihguih_cyber.model_bundle import ModelError  # noqa: E402


def test_sample_dir_is_found_in_a_source_checkout():
    folder = sample_dir()
    assert folder is not None and all((folder / n).is_file() for n in (*BUNDLE_FILES, SAMPLE_KEY))


def test_install_sample_trusts_the_key_and_the_engine_loads_it(tmp_path):
    source = sample_dir()
    assert source is not None
    bundle, trusted = tmp_path / "models" / "active", tmp_path / "models" / "trusted_keys"
    fingerprint = install_sample(source, bundle, trusted)
    assert len(fingerprint) == 64 and (trusted / f"{fingerprint[:32]}.pub").is_file()
    assert sorted(p.name for p in bundle.iterdir()) == sorted(BUNDLE_FILES)
    status = LocalAiEngine(bundle, trusted).status()
    assert status.available and "AMOSTRA" in status.detail
    install_sample(source, bundle, trusted)  # reinstalling replaces cleanly
    assert not (bundle.parent / "active.new").exists()


def test_a_damaged_copy_never_replaces_a_working_model(tmp_path):
    source = sample_dir()
    assert source is not None
    bundle, trusted = tmp_path / "active", tmp_path / "trusted"
    install_sample(source, bundle, trusted)
    broken = tmp_path / "broken"
    broken.mkdir()
    for name in (*BUNDLE_FILES, SAMPLE_KEY):
        (broken / name).write_bytes((source / name).read_bytes())
    data = bytearray((broken / "model.onnx").read_bytes())
    data[100] ^= 0xFF
    (broken / "model.onnx").write_bytes(bytes(data))
    with pytest.raises(ModelError):
        install_sample(broken, bundle, trusted)
    assert LocalAiEngine(bundle, trusted).status().available  # the previous good model is untouched
    assert not (tmp_path / "active.new").exists()


def test_selftest_runs_the_real_pipeline_on_a_synthetic_pe():
    assert selftest().startswith("nota ")


def test_selftest_fails_loudly_when_the_sample_is_tampered(tmp_path):
    source = sample_dir()
    assert source is not None
    copy = tmp_path / "s"
    copy.mkdir()
    for name in (*BUNDLE_FILES, SAMPLE_KEY):
        (copy / name).write_bytes((source / name).read_bytes())
    manifest = (copy / "manifest.json").read_bytes()
    (copy / "manifest.json").write_bytes(manifest.replace(b'"sample"', b'"validated"'))
    with pytest.raises(RuntimeError):
        selftest(copy)
