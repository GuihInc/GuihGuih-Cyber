"""End-to-end tests of the PySide6 window, driven offscreen with pytest-qt.

Modal dialogs are replaced by stubs, so the tests click the same handlers the
buttons call. Set GUIHGUIH_REQUIRE_UI_TESTS=1 (CI does) to fail instead of
skip when Qt cannot be imported.
"""

import os
from datetime import UTC, datetime, timedelta

import pytest

try:
    from PySide6.QtWidgets import QFileDialog, QMessageBox
except ImportError:
    if os.environ.get("GUIHGUIH_REQUIRE_UI_TESTS"):
        raise
    pytest.skip("PySide6/Qt não disponível neste ambiente", allow_module_level=True)

from guihguih_cyber.desktop import MainWindow
from guihguih_cyber.quarantine import Quarantine
from guihguih_cyber.storage import HistoryStore

YES = QMessageBox.StandardButton.Yes
NO = QMessageBox.StandardButton.No


@pytest.fixture
def store(tmp_path):
    return HistoryStore(tmp_path / "history.sqlite3")


@pytest.fixture
def window(qtbot, store, monkeypatch, key_provider):
    shown = []  # messages of error dialogs; tests assert it stays empty
    monkeypatch.setattr(QMessageBox, "critical", staticmethod(lambda *a, **k: shown.append(a[2] if len(a) > 2 else "")))
    monkeypatch.setattr(QMessageBox, "information", staticmethod(lambda *a, **k: None))
    win = MainWindow(store, Quarantine(store, key_provider=key_provider))
    win.error_dialogs = shown
    qtbot.addWidget(win)
    win.show()
    return win


def answer(monkeypatch, button):
    monkeypatch.setattr(QMessageBox, "warning", staticmethod(lambda *a, **k: button))


def old_scan(started_at):
    return {
        "started_at": started_at.isoformat(), "root_path": "antigo", "files_scanned": 1, "finding_count": 0,
        "error_count": 0, "cancelled": False,
        "files": [{"path": "antigo", "sha256": "a" * 64, "size": 1, "status": "clean_by_rules", "findings": [], "error": None}],
    }


def test_window_has_every_page(window):
    assert window.stack.count() == 9
    assert window.windowTitle() == "GuihGuih Cyber"


def test_scan_shows_finding_and_records_history(window, qtbot, tmp_path):
    sample = tmp_path / "synthetic.txt"
    sample.write_bytes(b"prefix EICAR-STANDARD-ANTIVIRUS-TEST-FILE suffix")
    with qtbot.waitSignal(window.signals.completed, timeout=10000):
        window.start_scan(str(sample))
    assert window.results.rowCount() == 1
    assert window.results.item(0, 0).text() == "finding"
    assert "DEMO-EICAR" in window.results.item(0, 3).text()
    assert "1 achados" in window.summary.text()
    assert window.history.rowCount() == 1


def test_report_notice_when_clean_entries_were_omitted(window):
    report = {
        "scan_id": 1, "files_scanned": 5, "finding_count": 0, "error_count": 0, "cancelled": False,
        "clean_entries_omitted": 3, "files": [],
    }
    window.show_report(report)
    assert "3 omitidos" in window.summary.text()


def test_quarantine_copy_restore_and_purge_flow(window, monkeypatch, tmp_path):
    source = tmp_path / "suspect.txt"
    source.write_bytes(b"synthetic fixture")
    restored = tmp_path / "restored.txt"
    answer(monkeypatch, YES)
    monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(source), "")))
    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(restored), "")))

    window.quarantine_file()
    assert window.qtable.rowCount() == 1
    assert "Criptografada" in window.qtable.item(0, 3).text()
    stored = next((tmp_path / "quarantine").glob("*.quarantined"))
    assert b"synthetic fixture" not in stored.read_bytes()  # encrypted at rest

    window.qtable.selectRow(0)
    window.restore_selected()
    assert restored.read_bytes() == b"synthetic fixture"

    window.purge_selected()
    assert window.qtable.rowCount() == 0
    assert source.exists()  # the original is never touched
    assert not stored.exists()
    assert window.error_dialogs == []


def test_declining_the_confirmation_changes_nothing(window, monkeypatch, tmp_path):
    source = tmp_path / "suspect.txt"
    source.write_bytes(b"x")
    monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(source), "")))
    answer(monkeypatch, NO)
    window.quarantine_file()
    assert window.qtable.rowCount() == 0

    answer(monkeypatch, YES)
    window.quarantine_file()
    window.qtable.selectRow(0)
    answer(monkeypatch, NO)
    window.purge_selected()
    assert window.qtable.rowCount() == 1
    assert len(list((tmp_path / "quarantine").glob("*.quarantined"))) == 1


def test_retention_setting_saves_and_prunes_history(window, store):
    assert window.history_retention.currentData() == 180
    store.save_scan(old_scan(datetime.now(UTC) - timedelta(days=100)))
    window.refresh_history()
    assert window.history.rowCount() == 1

    window.history_retention.setCurrentIndex(window.history_retention.findData(30))
    window.save_settings()

    assert store.get_preference("history_retention_days") == "30"
    assert window.history.rowCount() == 0
    assert "30 dias" in window.settings_feedback.text()
    assert "1 verificações" in window.settings_feedback.text()


def test_folder_monitor_page_reports_new_files(window, qtbot, monkeypatch, tmp_path):
    watched = tmp_path / "watched"
    watched.mkdir()
    monkeypatch.setattr(QFileDialog, "getExistingDirectory", staticmethod(lambda *a, **k: str(watched)))
    window.monitor.interval = 0.05

    window.add_monitor_folder()
    window.start_monitor()
    try:
        assert window.mon_status.text().startswith("Ativo")
        (watched / "novo.txt").write_text("x")
        qtbot.waitUntil(lambda: any("novo.txt" in window.mon_events.item(i).text() for i in range(window.mon_events.count())), timeout=5000)
    finally:
        window.stop_monitor()
    assert window.mon_status.text() == "Desligado"


def test_burst_of_changes_shows_and_persists_an_alert(window, store):
    window.ransomware_detector.threshold = 3
    for index in range(3):
        window._on_monitored_change(f"arquivo-{index}.txt")
    assert window.ransomware_alerts.count() == 1
    assert len(store.recent_security_alerts()) == 1
    assert "Alerta" in window.ransomware_status.text()


def test_quarantine_reports_missing_vault_without_copying(window, monkeypatch, tmp_path):
    from guihguih_cyber.vault import KeyUnavailableError

    class NoVault:
        def get_key(self, *, create):
            raise KeyUnavailableError("O cofre de credenciais do sistema não está disponível.")

    window.quarantine.key_provider = NoVault()
    source = tmp_path / "suspect.txt"
    source.write_bytes(b"x")
    answer(monkeypatch, YES)
    monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(source), "")))
    window.quarantine_file()
    assert window.qtable.rowCount() == 0
    assert any("cofre" in message for message in window.error_dialogs)
    assert list((tmp_path / "quarantine").glob("*")) == []


def test_engine_settings_default_off_and_status_when_unavailable(window, store):
    assert not window.clamav_enabled.isChecked()
    window.clamav_enabled.setChecked(True)
    window.clamd_address.setText("10.1.2.3:3310")  # non-loopback: refused, never contacted
    window.save_engine_settings()
    assert store.get_preference("clamav_enabled") == "1"
    assert "indisponível" in window.engine_status.text()
    window.clamav_enabled.setChecked(False)
    window.save_engine_settings()
    assert store.get_preference("clamav_enabled") == "0"
    assert "desativado" in window.engine_status.text()


def test_scan_summary_shows_engine_notes_and_incomplete(window, tmp_path):
    report = {
        "scan_id": 1, "files_scanned": 1, "finding_count": 0, "error_count": 0, "cancelled": False,
        "incomplete_count": 1, "engines_used": ["ClamAV"], "engine_notes": ["X ativado, mas indisponível: y"],
        "files": [{"path": "a", "sha256": "a" * 64, "size": 1, "status": "incomplete", "findings": [], "error": "ClamAV: timeout"}],
    }
    window.show_report(report)
    text = window.summary.text()
    assert "motores: ClamAV" in text and "1 não verificados por completo" in text and "indisponível" in text
    assert window.results.item(0, 3).text() == "ClamAV: timeout"


def _scan_eicar(window, tmp_path):
    folder = tmp_path / "s"
    folder.mkdir()
    (folder / "e.com").write_bytes(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    from guihguih_cyber.scanner import scan_path

    report = scan_path(folder)
    report["scan_id"] = window.store.save_scan(report)
    window.show_report(report)
    return folder / "e.com"


def test_sweep_is_off_by_default_and_moves_nothing(window, tmp_path, monkeypatch):
    shown = []
    monkeypatch.setattr(QMessageBox, "information", staticmethod(lambda *a, **k: shown.append(a[2])))
    target = _scan_eicar(window, tmp_path)
    window.start_sweep()
    assert target.exists() and "desligada" in shown[-1].lower() or "ativ" in shown[-1].lower()


def test_sweep_full_flow_and_cancel(window, tmp_path, monkeypatch):
    monkeypatch.setattr(QMessageBox, "information", staticmethod(lambda *a, **k: None))
    target = _scan_eicar(window, tmp_path)
    window.sweep_enabled.setChecked(True)
    monkeypatch.setattr(window, "_choose_sweep_targets", lambda plan: None)  # user cancels
    window.start_sweep()
    assert target.exists() and window.quarantine.items() == []
    monkeypatch.setattr(window, "_choose_sweep_targets", lambda plan: plan.targets)  # user confirms
    window.start_sweep()
    assert not target.exists() and len(window.quarantine.items()) == 1
    assert "1 arquivo" in window.sweep_summary
    assert window.error_dialogs == []


def test_trust_button_blocks_the_sweep(window, tmp_path, monkeypatch):
    monkeypatch.setattr(QMessageBox, "information", staticmethod(lambda *a, **k: None))
    answer(monkeypatch, YES)
    target = _scan_eicar(window, tmp_path)
    window.sweep_enabled.setChecked(True)
    window.results.setCurrentCell(0, 1)
    window.allow_selected_result()
    assert window.allow_table.rowCount() == 1
    window.start_sweep()
    assert target.exists()
    window.allow_table.setCurrentCell(0, 0)
    window.remove_allowed_selected()
    assert window.allow_table.rowCount() == 0


def test_defender_card_reports_unavailable_off_windows(window, store):
    window.defender_enabled.setChecked(True)
    window.save_defender_settings()
    assert store.get_preference("defender_scan_enabled") == "1"
    import sys

    if sys.platform != "win32":
        assert "indisponível" in window.defender_status.text() and "Windows" in window.defender_status.text()


def test_native_protection_button_fills_status(window):
    window.show_native_protection()
    text = window.native_status.text()
    assert "✔" in text or "✖" in text  # the host OS always yields at least one observed item


def test_yara_settings_flow(window, store, tmp_path):
    pytest.importorskip("yara_x")
    import json

    pack = tmp_path / "rules" / "demo"
    pack.mkdir(parents=True)
    (pack / "pack.json").write_text(json.dumps({"name": "demo", "version": "1", "license": "MIT"}))
    (pack / "r.yar").write_text('rule t { strings: $a = "GUIHGUIH-YARA-SYNTHETIC-0001" condition: $a }')
    window.yara_enabled.setChecked(True)
    window.yara_dir.setText(str(tmp_path / "rules"))
    window.save_yara_settings()
    assert store.get_preference("yara_enabled") == "1" and "YARA-X ativo" in window.yara_status.text()
    window.yara_licenses.setText("Apache-2.0")  # MIT no longer accepted
    window.save_yara_settings()
    assert "indisponível" in window.yara_status.text() and "licença" in window.yara_status.text()
    window.yara_dir.setText("")
    window.save_yara_settings()
    assert "Escolha a pasta" in window.yara_status.text()


def test_ai_settings_fail_safe_and_trust_key_flow(window, store, tmp_path, monkeypatch):
    from guihguih_cyber.model_bundle import generate_keypair

    window.ai_enabled.setChecked(True)
    window.save_ai_settings()
    assert store.get_preference("ai_enabled") == "1" and "indisponível" in window.ai_status.text()  # nothing installed: no opinion
    pub = tmp_path / "signer.pub"
    pub.write_bytes(generate_keypair()[1])
    monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(pub), "")))
    answer(monkeypatch, NO)
    window.trust_ai_key()
    assert not (tmp_path / "models").exists() and not list(store.path.parent.glob("models/trusted_keys/*.pub"))
    answer(monkeypatch, YES)
    window.trust_ai_key()
    assert len(list(store.path.parent.glob("models/trusted_keys/*.pub"))) == 1
    junk = tmp_path / "junk.pub"
    junk.write_text("not a key")
    monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(junk), "")))
    window.trust_ai_key()
    assert len(window.error_dialogs) == 1 and len(list(store.path.parent.glob("models/trusted_keys/*.pub"))) == 1


def test_overview_button_scans_the_system_after_confirmation(window, qtbot, monkeypatch, tmp_path):
    from types import SimpleNamespace

    import guihguih_cyber.desktop as desktop

    root = tmp_path / "fakesys"
    root.mkdir()
    (root / "a.txt").write_text("hello")
    (root / "skipme").mkdir()
    (root / "skipme" / "b.txt").write_text("hidden")
    monkeypatch.setattr(desktop, "system_scan", lambda **kw: SimpleNamespace(label="o Windows", root=root, exclude=(root / "skipme",)))
    assert window.system_scan_button.text() == "Varrer " + system_scan_label()
    monkeypatch.setattr(QMessageBox, "question", staticmethod(lambda *a, **k: NO))
    window.start_system_scan()
    assert window.results.rowCount() == 0 and not window._scanning  # declining starts nothing
    monkeypatch.setattr(QMessageBox, "question", staticmethod(lambda *a, **k: YES))
    with qtbot.waitSignal(window.signals.completed, timeout=10000):
        window.start_system_scan()
    assert window.nav.currentRow() == 1
    assert [window.results.item(r, 1).text().endswith("a.txt") for r in range(window.results.rowCount())] == [True]
    assert "1 arquivos" in window.summary.text() and not window._scanning


def system_scan_label():
    from guihguih_cyber.syscan import system_scan

    return system_scan().label


def test_second_scan_is_refused_while_one_runs(window, monkeypatch):
    window._scanning = True
    shown = []
    monkeypatch.setattr(QMessageBox, "information", staticmethod(lambda *a, **k: shown.append(a[2])))
    window.start_scan("/nonexistent")
    assert shown and "andamento" in shown[0]


def test_ai_page_without_setup_is_honest_and_does_not_enable_anything(window, store, monkeypatch):
    import guihguih_cyber.desktop as desktop

    monkeypatch.setattr(desktop, "sample_dir", lambda: None)
    monkeypatch.setattr(desktop, "missing_packages", lambda: [])  # the runtime may be absent here (macOS Intel)
    window.refresh_ai_page()
    assert "Sem modelo" in window.ai_page_status.text() and not window.ai_activate_button.isEnabled()
    assert store.get_preference("ai_enabled", "0") == "0"


def test_ai_page_reports_missing_packages(window, monkeypatch):
    import guihguih_cyber.desktop as desktop

    monkeypatch.setattr(desktop, "missing_packages", lambda: ["onnxruntime"])
    window.refresh_ai_page()
    assert "Indisponível" in window.ai_page_status.text() and "onnxruntime" in window.ai_page_detail.text()
    assert not window.ai_activate_button.isEnabled() and not window.ai_test_button.isEnabled()


def test_ai_page_activation_flow_with_the_shipped_sample(window, store, monkeypatch, tmp_path):
    pytest.importorskip("onnxruntime")
    pytest.importorskip("pefile")
    from guihguih_cyber.ai_setup import SAMPLE_KEY, sample_dir
    from guihguih_cyber.model_bundle import key_fingerprint_of_file
    from guihguih_cyber.pe_features.selftest import minimal_pe

    source = sample_dir()
    assert source is not None
    seen = []
    monkeypatch.setattr(QMessageBox, "warning", staticmethod(lambda *a, **k: seen.append(a[2]) or NO))
    window.activate_ai()
    assert key_fingerprint_of_file(source / SAMPLE_KEY) in seen[0] and "AMOSTRA" in seen[0]
    assert store.get_preference("ai_enabled", "0") == "0"  # declining changes nothing
    answer(monkeypatch, YES)
    window.activate_ai()
    assert store.get_preference("ai_enabled", "0") == "1" and window.ai_enabled.isChecked()
    assert "Ativa" in window.ai_page_status.text() and window.ai_test_button.isEnabled()
    shown = []
    monkeypatch.setattr(QMessageBox, "information", staticmethod(lambda *a, **k: shown.append(a[2])))
    sample_pe = tmp_path / "tiny.exe"
    sample_pe.write_bytes(minimal_pe())
    monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(sample_pe), "")))
    window.test_ai_file()
    assert "Nota de risco" in shown[-1] and "abaixo do limiar" in shown[-1]
    window.deactivate_ai()
    assert store.get_preference("ai_enabled", "0") == "0" and "desligada" in window.ai_page_status.text()
    assert not window.error_dialogs


def test_overview_headline_and_tiles_follow_real_data(window, store, qtbot, tmp_path):
    assert window.hero.property("level") == "none" and "Nenhuma verificação" in window.hero_title.text()
    assert window.tiles["quarantine"].value_label.text() == "Nenhum item"
    assert window.tiles["monitor"].value_label.text() == "Desligado" and window.tiles["ai"].value_label.text() == "Desligada"
    folder = tmp_path / "f"
    folder.mkdir()
    (folder / "a.txt").write_text("hello")
    with qtbot.waitSignal(window.signals.completed, timeout=10000):
        window.start_scan(str(folder))
    assert window.hero.property("level") == "ok" and window.status_ring.level == "ok"
    assert "Sem achados" in window.hero_title.text() and window.tiles["history"].value_label.text() == "1 verificação"
    (folder / "bad.txt").write_bytes(b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE")
    with qtbot.waitSignal(window.signals.completed, timeout=10000):
        window.start_scan(str(folder))
    assert window.hero.property("level") == "warn" and "para revisar" in window.hero_title.text()
    store.set_preference("ai_enabled", "1")
    window.refresh_overview()
    assert window.tiles["ai"].value_label.text() == "Ligada nas verificações"


def test_tiles_navigate_to_their_pages(window):
    window.tiles["quarantine"].click()
    assert window.nav.currentRow() == 3
    window.nav.setCurrentRow(0)
    window.tiles["history"].click()
    assert window.nav.currentRow() == 4


def test_painted_icons_are_not_blank():
    from guihguih_cyber.icons import NAMES, make_pixmap

    for name in NAMES:
        image = make_pixmap(name, "#ffffff", 24, 1.0).toImage()
        assert any(image.pixelColor(x, y).alpha() > 0 for x in range(24) for y in range(24)), name
