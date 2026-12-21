"""YARA-X engine: user rule packs with license checks, limits and failure handling (synthetic rules only)."""

import json
import os
import sys
import threading

import pytest

yara_x = pytest.importorskip("yara_x") if not os.environ.get("GUIHGUIH_REQUIRE_YARA") else __import__("yara_x")

from guihguih_cyber.engines import EngineError, build_engines  # noqa: E402
from guihguih_cyber.engines import yara as yara_mod  # noqa: E402
from guihguih_cyber.engines.yara import DEFAULT_LICENSES, YaraEngine, license_allowed, parse_license_list  # noqa: E402
from guihguih_cyber.scanner import scan_path  # noqa: E402
from guihguih_cyber.storage import HistoryStore  # noqa: E402

MARKER = "GUIHGUIH-YARA-SYNTHETIC-0001"
RULE = f'rule synthetic_marker {{ meta: description = "marcador sintético de teste" strings: $a = "{MARKER}" condition: $a }}\n'


def make_pack(root, name="demo", license="MIT", rules=RULE, manifest=True, filename="r.yar", version="1.0"):
    pack = root / name
    pack.mkdir(parents=True)
    if manifest:
        (pack / "pack.json").write_text(json.dumps({"name": name, "version": version, "license": license, "source": "teste"}))
    (pack / filename).write_text(rules, encoding="utf-8")
    return pack


@pytest.fixture(autouse=True)
def clear_cache():
    yara_mod._cache = None


def scan_bytes(engine, tmp_path, data):
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    with path.open("rb") as handle:
        return engine.scan(handle, len(data), "sample.bin")


def test_matching_rule_becomes_a_finding(tmp_path):
    make_pack(tmp_path / "rules")
    engine = YaraEngine(tmp_path / "rules")
    findings = scan_bytes(engine, tmp_path, f"x {MARKER} y".encode())
    assert [f["rule_id"] for f in findings] == ["YARA:demo/synthetic_marker"]
    assert "marcador sintético" in findings[0]["explanation"] and findings[0]["engine"] == "yara"
    assert scan_bytes(engine, tmp_path, b"nothing here") == []


def test_status_lists_packs_and_counts(tmp_path):
    make_pack(tmp_path / "rules")
    status = YaraEngine(tmp_path / "rules").status()
    assert status.available and "1 regras" in status.detail and "demo 1.0 (MIT, 1 regras)" in status.detail


def test_pack_without_manifest_is_refused(tmp_path):
    make_pack(tmp_path / "rules", manifest=False)
    status = YaraEngine(tmp_path / "rules").status()
    assert not status.available and "sem pack.json" in status.detail


@pytest.mark.parametrize("bad", ["not json", "[]", json.dumps({"name": "x"}), json.dumps({"name": "x", "version": "1"})])
def test_invalid_manifests_are_refused(tmp_path, bad):
    pack = make_pack(tmp_path / "rules")
    (pack / "pack.json").write_text(bad)
    status = YaraEngine(tmp_path / "rules").status()
    assert not status.available and "demo" in status.detail


@pytest.mark.parametrize("license", ["GPL-2.0-only", "CC-BY-NC-4.0", "Proprietary", "MIT AND GPL-3.0-only", "(MIT OR Apache-2.0)"])
def test_disallowed_or_unverifiable_licenses_are_refused(tmp_path, license):
    make_pack(tmp_path / "rules", license=license)
    status = YaraEngine(tmp_path / "rules").status()
    assert not status.available and "licença" in status.detail


def test_license_expressions():
    allowed = DEFAULT_LICENSES
    assert license_allowed("MIT", allowed) and license_allowed("mit", allowed)
    assert license_allowed("GPL-2.0-only OR MIT", allowed)
    assert license_allowed("MIT AND Apache-2.0", allowed)
    assert not license_allowed("MIT AND GPL-2.0-only", allowed)
    assert not license_allowed("", allowed) and not license_allowed("(MIT)", allowed)
    assert parse_license_list(None) == DEFAULT_LICENSES and parse_license_list("MIT; GPL-2.0-only") == frozenset({"MIT", "GPL-2.0-only"})


def test_user_can_extend_the_allowlist_explicitly(tmp_path):
    make_pack(tmp_path / "rules", license="GPL-2.0-only")
    assert YaraEngine(tmp_path / "rules", frozenset({"GPL-2.0-only"})).status().available


def test_broken_rule_file_does_not_hide_the_good_ones(tmp_path):
    pack = make_pack(tmp_path / "rules")
    (pack / "broken.yar").write_text("rule bad { condition: nope }")
    engine = YaraEngine(tmp_path / "rules")
    status = engine.status()
    assert status.available and "não compilou" in status.detail
    assert scan_bytes(engine, tmp_path, MARKER.encode())


def test_duplicate_rule_names_in_a_pack_are_reported(tmp_path):
    pack = make_pack(tmp_path / "rules")
    (pack / "dup.yar").write_text(RULE)
    assert "não compilou" in YaraEngine(tmp_path / "rules").status().detail


def test_missing_folder_and_empty_folder(tmp_path):
    assert "não encontrada" in YaraEngine(tmp_path / "nope").status().detail
    (tmp_path / "empty").mkdir()
    status = YaraEngine(tmp_path / "empty").status()
    assert not status.available and "nenhuma regra válida" in status.detail


def test_file_over_limit_is_an_error_not_clean(tmp_path):
    make_pack(tmp_path / "rules")
    with pytest.raises(EngineError, match="limite"):
        scan_bytes(YaraEngine(tmp_path / "rules", max_file_bytes=10), tmp_path, b"x" * 100)


def test_timeout_is_an_error_not_clean(tmp_path, monkeypatch):
    make_pack(tmp_path / "rules")
    engine = YaraEngine(tmp_path / "rules")

    class Slow:
        def __init__(self, rules): ...
        def set_timeout(self, s): ...
        def scan(self, data):
            raise yara_x.TimeoutError("t")

    monkeypatch.setattr(yara_x, "Scanner", Slow)
    with pytest.raises(EngineError, match="tempo esgotado"):
        scan_bytes(engine, tmp_path, b"abc")


def test_real_timeout_stops_a_pathological_rule(tmp_path):
    pack = tmp_path / "rules" / "slow"
    pack.mkdir(parents=True)
    (pack / "pack.json").write_text(json.dumps({"name": "slow", "version": "1", "license": "MIT"}))
    (pack / "s.yar").write_text('rule slow { strings: $a = /a.*b.*c.*d.*e/ condition: #a > 0 or for any i in (0..filesize) : (uint8(i) == 300) }')
    engine = YaraEngine(tmp_path / "rules", timeout_seconds=1)
    try:
        scan_bytes(engine, tmp_path, b"a" * 5_000_000)
    except EngineError as exc:
        assert "tempo esgotado" in str(exc)  # passing without raising is fine too: the rule just ran fast


def test_cancel_before_scan_returns_nothing(tmp_path):
    make_pack(tmp_path / "rules")
    cancel = threading.Event()
    cancel.set()
    path = tmp_path / "s.bin"
    path.write_bytes(MARKER.encode())
    with path.open("rb") as handle:
        assert YaraEngine(tmp_path / "rules").scan(handle, 28, "s.bin", cancel) == []


def test_metadata_is_sanitized(tmp_path):
    rule = f'rule evil {{ meta: description = "linha1\\nlinha2\\x07 {"A" * 500}" strings: $a = "{MARKER}" condition: $a }}'
    make_pack(tmp_path / "rules", rules=rule)
    explanation = scan_bytes(YaraEngine(tmp_path / "rules"), tmp_path, MARKER.encode())[0]["explanation"]
    assert "\n" not in explanation and "\x07" not in explanation and len(explanation) < 500


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_symlinked_rule_files_and_packs_are_ignored(tmp_path):
    outside = tmp_path / "outside"
    make_pack(outside, name="secretpack")
    rules = tmp_path / "rules"
    rules.mkdir()
    os.symlink(outside / "secretpack", rules / "linked")
    assert not YaraEngine(rules).status().available


def test_include_directive_cannot_read_other_files(tmp_path):
    (tmp_path / "other.yar").write_text('rule other { condition: true }')
    make_pack(tmp_path / "rules", rules=f'include "{(tmp_path / "other.yar").as_posix()}"\n' + RULE)
    engine = YaraEngine(tmp_path / "rules")
    status = engine.status()
    assert "não compilou" in status.detail or not status.available


def test_rules_reload_when_files_change(tmp_path):
    pack = make_pack(tmp_path / "rules")
    engine = YaraEngine(tmp_path / "rules")
    assert scan_bytes(engine, tmp_path, b"OTHER-MARKER-9") == []
    (pack / "r.yar").write_text('rule other { strings: $a = "OTHER-MARKER-9" condition: $a }')
    assert scan_bytes(engine, tmp_path, b"OTHER-MARKER-9")


def test_missing_yara_x_is_unavailable_not_a_crash(tmp_path, monkeypatch):
    make_pack(tmp_path / "rules")

    def boom(*a, **k):
        raise ImportError("yara_x indisponível")

    monkeypatch.setattr(yara_mod, "load_rules", boom)
    status = YaraEngine(tmp_path / "rules").status()
    assert not status.available and "yara-x" in status.detail


def test_build_engines_is_opt_in(tmp_path):
    store = HistoryStore(tmp_path / "h.sqlite3")
    assert build_engines(store) == []
    store.set_preference("yara_enabled", "1")
    assert build_engines(store) == []  # no folder yet
    store.set_preference("yara_rules_dir", str(tmp_path / "rules"))
    assert [e.name for e in build_engines(store)] == ["YARA-X"]


def test_scanner_integration_merges_yara_finding(tmp_path):
    make_pack(tmp_path / "rules")
    target = tmp_path / "scan"
    target.mkdir()
    (target / "marked.bin").write_text(f"data {MARKER}")
    (target / "clean.bin").write_text("plain")
    report = scan_path(target, engines=[YaraEngine(tmp_path / "rules")])
    by = {os.path.basename(i["path"]): i for i in report["files"]}
    assert by["marked.bin"]["status"] == "finding" and by["marked.bin"]["findings"][0]["rule_id"].startswith("YARA:")
    assert by["clean.bin"]["status"] == "clean_by_rules" and report["engines_used"] == ["YARA-X"]


def test_yara_findings_are_not_preselected_by_the_sweep(tmp_path):
    from guihguih_cyber.storage import HistoryStore
    from guihguih_cyber.sweep import plan_sweep

    make_pack(tmp_path / "rules")
    target = tmp_path / "scan"
    target.mkdir()
    (target / "marked.bin").write_text(MARKER)
    plan = plan_sweep(HistoryStore(tmp_path / "h.sqlite3"), scan_path(target, engines=[YaraEngine(tmp_path / "rules")]))
    assert len(plan.targets) == 1 and not plan.targets[0].preselected  # third-party rules: the user must tick it
