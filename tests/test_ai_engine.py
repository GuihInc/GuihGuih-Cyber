"""The local AI engine, end to end with a tiny hand-built ONNX model (file size above a limit => risk).

The model is a stand-in so the test needs no training data; it exercises the real path: signature check,
ONNX Runtime inference, worker-process feature extraction, findings, failure handling and the sweep rules.
"""

import hashlib
import json
import os
import sys

import pytest
from hang_worker import hang_worker

for module in ("onnxruntime", "onnx", "numpy", "pefile"):
    try:
        __import__(module)
    except ImportError:
        if os.environ.get("GUIHGUIH_REQUIRE_AI") == "1":
            raise
        pytest.skip(f"{module} não disponível neste sistema (a IA local é opcional)", allow_module_level=True)

import numpy as np  # noqa: E402
import onnx  # noqa: E402
from onnx import TensorProto, helper, numpy_helper  # noqa: E402

from guihguih_cyber.engines import EngineError, build_engines  # noqa: E402
from guihguih_cyber.engines import ai as ai_mod  # noqa: E402
from guihguih_cyber.engines.ai import LocalAiEngine  # noqa: E402
from guihguih_cyber.model_bundle import generate_keypair, sign_bundle  # noqa: E402
from guihguih_cyber.scanner import scan_path  # noqa: E402
from guihguih_cyber.storage import HistoryStore  # noqa: E402
from guihguih_cyber.sweep import plan_sweep  # noqa: E402

FEATURES = 2560
SIZE_LIMIT = 5000.0


def pe_like(length: int) -> bytes:
    return b"MZ" + (bytes(range(256)) * (length // 256 + 1))[: length - 2]


def build_model(path):
    """p = sigmoid((file_size - SIZE_LIMIT) / 1000), output [1-p, p] as 'probabilities'."""
    weights = np.zeros((FEATURES, 1), dtype=np.float32)
    weights[0, 0] = 1 / 1000
    nodes = [
        helper.make_node("Gemm", ["input", "W", "B"], ["z"]),
        helper.make_node("Sigmoid", ["z"], ["p"]),
        helper.make_node("Sub", ["one", "p"], ["q"]),
        helper.make_node("Concat", ["q", "p"], ["probabilities"], axis=1),
    ]
    graph = helper.make_graph(
        nodes,
        "size-model",
        [helper.make_tensor_value_info("input", TensorProto.FLOAT, [None, FEATURES])],
        [helper.make_tensor_value_info("probabilities", TensorProto.FLOAT, [None, 2])],
        [numpy_helper.from_array(weights, "W"), numpy_helper.from_array(np.array([-SIZE_LIMIT / 1000], dtype=np.float32), "B"), numpy_helper.from_array(np.array([1.0], dtype=np.float32), "one")],
    )
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 15)])
    model.ir_version = 8
    onnx.save(model, str(path))


@pytest.fixture(scope="module")
def signing():
    private, public = generate_keypair()
    return private, public


@pytest.fixture
def setup(tmp_path, signing):
    private, public = signing
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    build_model(bundle / "model.onnx")
    manifest = {
        "schema": 1,
        "name": "size-test-model",
        "status": "sample",
        "model_file": "model.onnx",
        "model_sha256": hashlib.sha256((bundle / "model.onnx").read_bytes()).hexdigest(),
        "feature_version": "ember2024-v3-noauthenticode",
        "n_features": FEATURES,
        "threshold": 0.5,
        "dataset": {"name": "synthetic", "license": "CC0-1.0", "revision": "none"},
        "metrics": {},
    }
    (bundle / "manifest.json").write_text(json.dumps(manifest))
    sign_bundle(bundle, private)
    trusted = tmp_path / "trusted"
    trusted.mkdir()
    (trusted / "key.pub").write_bytes(public)
    engines = []

    def make(**kwargs):
        engine = LocalAiEngine(bundle, trusted, **kwargs)
        engines.append(engine)
        return engine

    make.bundle, make.trusted = bundle, trusted
    yield make
    for engine in engines:
        engine.close()


def scan_bytes(engine, tmp_path, data):
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    with path.open("rb") as handle:
        return engine.scan(handle, len(data), "sample.bin")


def test_status_reports_the_signed_model(setup):
    status = setup().status()
    assert status.available and "size-test-model" in status.detail and "AMOSTRA" in status.detail


def test_large_pe_like_file_is_flagged_with_score_and_sample_warning(setup, tmp_path):
    findings = scan_bytes(setup(), tmp_path, pe_like(9000))
    assert len(findings) == 1
    finding = findings[0]
    assert finding["rule_id"] == "AI:size-test-model" and finding["engine"] == "ai" and float(finding["score"]) > 0.9
    assert "AMOSTRA" in finding["explanation"] and "estimativa" in finding["explanation"]


def test_small_pe_like_file_is_not_flagged(setup, tmp_path):
    assert scan_bytes(setup(), tmp_path, pe_like(1500)) == []


def test_files_that_are_not_pe_or_out_of_range_are_not_evaluated(setup, tmp_path):
    engine = setup(max_file_bytes=20_000)
    assert scan_bytes(engine, tmp_path, b"PK" + b"\0" * 9000) == []  # not a PE
    assert scan_bytes(engine, tmp_path, b"MZ") == []  # too small
    assert scan_bytes(engine, tmp_path, pe_like(30_000)) == []  # above the size cap


def test_cancel_returns_nothing(setup, tmp_path):
    import threading

    cancel = threading.Event()
    cancel.set()
    path = tmp_path / "s.bin"
    path.write_bytes(pe_like(9000))
    with path.open("rb") as handle:
        assert setup().scan(handle, 9000, "s.bin", cancel) == []


def test_unsigned_or_tampered_bundles_make_the_engine_unavailable(setup):
    engine = setup()
    assert engine.status().available
    (setup.bundle / "model.onnx").write_bytes(b"changed")
    status = setup().status()
    assert not status.available and "hash" in status.detail
    (setup.bundle / "manifest.sig").unlink()
    assert not setup().status().available


def test_no_trusted_key_means_unavailable_and_scanning_raises(setup, tmp_path):
    (setup.trusted / "key.pub").unlink()
    engine = setup()
    status = engine.status()
    assert not status.available and "chave" in status.detail
    with pytest.raises(EngineError):
        scan_bytes(engine, tmp_path, pe_like(9000))


def test_missing_packages_are_reported(setup, monkeypatch):
    monkeypatch.setattr(ai_mod, "missing_packages", lambda: ["onnxruntime"])
    assert "faltam pacotes: onnxruntime" in setup().status().detail
    monkeypatch.undo()
    monkeypatch.setattr(sys, "frozen", True, raising=False)  # packaged apps use the same checks as a source install
    assert setup().status().available


def test_extraction_timeout_is_an_error_not_clean(setup, tmp_path):
    engine = setup(timeout_seconds=1.0)
    engine._extractor._target = hang_worker  # takes the bytes and never answers
    with pytest.raises(EngineError, match="interrompida"):
        scan_bytes(engine, tmp_path, pe_like(9000))
    assert engine._extractor._process is None  # the stuck worker was killed


def test_scanner_integration_flags_marks_incomplete_and_closes_workers(setup, tmp_path):
    folder = tmp_path / "scan"
    folder.mkdir()
    (folder / "big.exe").write_bytes(pe_like(9000))
    (folder / "small.exe").write_bytes(pe_like(1500))
    (folder / "doc.txt").write_text("hello")
    engine = setup()
    report = scan_path(folder, engines=[engine])
    by = {os.path.basename(i["path"]): i for i in report["files"]}
    assert by["big.exe"]["status"] == "finding" and by["small.exe"]["status"] == "clean_by_rules" and by["doc.txt"]["status"] == "clean_by_rules"
    assert report["engines_used"] == ["IA local"]
    assert engine._extractor._process is None  # scan_path released the worker process

    slow = setup(timeout_seconds=1.0)
    slow._extractor._target = hang_worker
    report = scan_path(folder, engines=[slow])
    assert {os.path.basename(i["path"]): i["status"] for i in report["files"]}["big.exe"] == "incomplete"


def test_ai_findings_are_never_preselected_by_the_sweep(setup, tmp_path):
    folder = tmp_path / "scan"
    folder.mkdir()
    (folder / "big.exe").write_bytes(pe_like(9000))
    store = HistoryStore(tmp_path / "h.sqlite3")
    plan = plan_sweep(store, scan_path(folder, engines=[setup()]))
    assert len(plan.targets) == 1 and not plan.targets[0].preselected


def test_build_engines_is_opt_in_and_uses_the_default_folders(tmp_path):
    store = HistoryStore(tmp_path / "data" / "h.sqlite3")
    assert [e.name for e in build_engines(store)] == []
    store.set_preference("ai_enabled", "1")
    engine = build_engines(store)[0]
    assert engine.name == "IA local" and engine.bundle_dir == tmp_path / "data" / "models" / "active"
    assert engine.trusted_keys_dir == tmp_path / "data" / "models" / "trusted_keys"
    assert not engine.status().available  # nothing installed yet: fails safe
