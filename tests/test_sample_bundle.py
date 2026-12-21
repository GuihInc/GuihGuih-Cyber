"""The committed sample model bundle must stay verifiable, honest about its status and consistent with the code."""

import json
from pathlib import Path

import pytest

from guihguih_cyber.model_bundle import ModelError, load_bundle, load_public_key
from guihguih_cyber.pe_features import FEATURE_VERSION, PEFeatureExtractor

SAMPLE = Path(__file__).resolve().parent.parent / "models" / "sample"


def test_sample_bundle_verifies_with_its_public_key_and_is_marked_as_a_sample():
    bundle = load_bundle(SAMPLE, [load_public_key((SAMPLE / "sample-signer.pub").read_bytes())])
    assert bundle.status == "sample" and "NÃO validado" in bundle.describe()
    assert bundle.manifest["feature_version"] == FEATURE_VERSION and bundle.manifest["n_features"] == PEFeatureExtractor().dim
    assert bundle.manifest["dataset"]["license"] == "apache-2.0" and bundle.manifest["dataset"]["name"] == "joyce8/EMBER2024"


def test_sample_bundle_is_refused_by_any_other_key():
    from guihguih_cyber.model_bundle import generate_keypair

    with pytest.raises(ModelError):
        load_bundle(SAMPLE, [load_public_key(generate_keypair()[1])])


def test_published_metrics_match_the_manifest():
    manifest = json.loads((SAMPLE / "manifest.json").read_text())
    metrics = json.loads((SAMPLE / "metrics.json").read_text())
    assert manifest["threshold"] == metrics["threshold"]
    assert manifest["metrics"]["test_roc_auc"] == metrics["test"]["roc_auc"]
    assert manifest["metrics"]["challenge_detection_rate"] == metrics["challenge"]["detection_rate_at_threshold"]


def test_sample_runs_through_the_engine_when_the_ai_extra_is_installed(tmp_path):
    pytest.importorskip("onnxruntime")
    pytest.importorskip("pefile")
    from guihguih_cyber.engines.ai import LocalAiEngine

    trusted = tmp_path / "trusted"
    trusted.mkdir()
    (trusted / "k.pub").write_bytes((SAMPLE / "sample-signer.pub").read_bytes())
    engine = LocalAiEngine(SAMPLE, trusted)
    try:
        assert engine.status().available
    finally:
        engine.close()
