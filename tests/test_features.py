import hashlib
import sqlite3
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from guihguih_cyber.monitor import FolderMonitor
from guihguih_cyber.quarantine import Quarantine, QuarantineError
from guihguih_cyber.ransomware import ChangeBurstDetector
from guihguih_cyber.scanner import scan_path
from guihguih_cyber.storage import SCHEMA_VERSION, HistoryStore, StorageError


class FeatureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = HistoryStore(self.root / "history.sqlite3")

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def _wait_for(condition, timeout=3.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and not condition():
            time.sleep(.02)

    def test_preferences_use_default_and_persist_locally(self):
        self.assertEqual(self.store.get_preference("monitor_poll_interval", "2.0"), "2.0")
        self.store.set_preference("monitor_poll_interval", "5.0")
        self.assertEqual(self.store.get_preference("monitor_poll_interval", "2.0"), "5.0")

    def test_ransomware_heuristic_alerts_once_per_burst_and_resets(self):
        detector = ChangeBurstDetector(threshold=3, window_seconds=10)
        self.assertIsNone(detector.record_change("a", now=1))
        self.assertIsNone(detector.record_change("b", now=2))
        alert = detector.record_change("c", now=3)
        self.assertEqual(alert["event_count"], 3)
        self.assertIsNone(detector.record_change("d", now=4))
        self.assertIsNone(detector.record_change("e", now=20))
        self.assertIsNone(detector.record_change("f", now=21))
        next_alert = detector.record_change("g", now=22)
        self.assertEqual(next_alert["event_count"], 3)

    def test_ransomware_heuristic_counts_distinct_files_not_repeated_writes(self):
        detector = ChangeBurstDetector(threshold=2, window_seconds=10)
        self.assertIsNone(detector.record_change("same-file", now=1))
        self.assertIsNone(detector.record_change("same-file", now=2))
        alert = detector.record_change("another-file", now=3)
        self.assertEqual(alert["event_count"], 2)

    def test_ransomware_alert_is_persisted_without_file_paths(self):
        alert = {
            "created_at": "2026-11-08T12:00:00+00:00",
            "rule_id": "LOCAL-CHANGE-BURST",
            "event_count": 10,
            "window_seconds": 10.0,
        }
        self.store.save_security_alert(alert)
        rows = self.store.recent_security_alerts()
        self.assertEqual(rows[0]["rule_id"], "LOCAL-CHANGE-BURST")
        self.assertNotIn("path", rows[0])

    def test_quarantine_copy_and_restore_verified(self):
        source = self.root / "sample.txt"
        source.write_bytes(b"safe synthetic fixture")
        quarantine = Quarantine(self.store, self.root / "q")
        with self.assertRaises(QuarantineError):
            quarantine.quarantine_copy(source, confirmed=False)
        item = quarantine.quarantine_copy(source, confirmed=True)
        self.assertTrue(source.exists())
        restored = quarantine.restore_copy(item["id"], self.root / "restored.txt", confirmed=True)
        self.assertEqual(restored.read_bytes(), source.read_bytes())
        self.assertEqual(hashlib.sha256(restored.read_bytes()).hexdigest(), item["sha256"])

    def test_quarantine_refuses_overwrite(self):
        source = self.root / "sample.txt"
        source.write_bytes(b"x")
        quarantine = Quarantine(self.store, self.root / "q")
        item = quarantine.quarantine_copy(source, confirmed=True)
        destination = self.root / "existing.txt"
        destination.write_text("keep")
        with self.assertRaises(QuarantineError):
            quarantine.restore_copy(item["id"], destination, confirmed=True)
        self.assertEqual(destination.read_text(), "keep")

    def test_monitor_requires_explicit_folder_and_emits_change(self):
        events = []
        root = self.root / "watch"
        root.mkdir()
        monitor = FolderMonitor(lambda path: events.append(path), interval=.03)
        with self.assertRaises(ValueError):
            monitor.start()
        monitor.add_folder(root)
        monitor.start()
        try:
            time.sleep(.06)
            file = root / "changed.txt"
            file.write_text("first")
            time.sleep(.06)
            file.write_text("second")
            time.sleep(.12)
        finally:
            monitor.stop()
        self.assertTrue(any(event.resolve() == file.resolve() for event in events))

    def test_quarantine_refuses_symlink(self):
        source = self.root / "sample.txt"
        source.write_bytes(b"fixture")
        alias = self.root / "alias.txt"
        try:
            alias.symlink_to(source)
        except (OSError, NotImplementedError):
            self.skipTest("symlink privilege unavailable")
        with self.assertRaises(QuarantineError):
            Quarantine(self.store, self.root / "q").quarantine_copy(alias, confirmed=True)

    def test_scanner_refuses_symlink_target(self):
        source = self.root / "source.txt"
        source.write_bytes(b"harmless")
        alias = self.root / "alias.txt"
        try:
            alias.symlink_to(source)
        except (OSError, NotImplementedError):
            self.skipTest("symlink privilege unavailable")
        report = scan_path(alias)
        self.assertEqual(report["error_count"], 1)
        self.assertIsNone(report["files"][0]["sha256"])

    def test_monitor_reports_new_files_but_not_preexisting_ones(self):
        events = []
        root = self.root / "watch-new"
        root.mkdir()
        existing = root / "existing.txt"
        existing.write_text("already here")
        monitor = FolderMonitor(lambda path: events.append(path.name), interval=.03)
        monitor.add_folder(root)
        monitor.start()
        try:
            (root / "created.txt").write_text("new")
            self._wait_for(lambda: "created.txt" in events)
            time.sleep(.1)
        finally:
            monitor.stop()
        self.assertIn("created.txt", events)
        self.assertNotIn("existing.txt", events)

    def test_monitor_survives_callback_errors_and_forgets_deleted_files(self):
        calls = []

        def callback(path):
            calls.append(path.name)
            raise RuntimeError("boom")

        root = self.root / "watch-errors"
        root.mkdir()
        doomed = root / "doomed.txt"
        doomed.write_text("x")
        monitor = FolderMonitor(callback, interval=.03)
        resolved = monitor.add_folder(root)
        monitor.start()
        try:
            (root / "first.txt").write_text("1")
            self._wait_for(lambda: "first.txt" in calls)
            doomed.unlink()
            (root / "second.txt").write_text("2")
            self._wait_for(lambda: "second.txt" in calls)
            self.assertTrue(monitor.active)
            self.assertNotIn(resolved / "doomed.txt", monitor._known[resolved])
        finally:
            monitor.stop()

    def test_quarantine_records_audit_trail_and_purge_only_removes_copy(self):
        source = self.root / "sample.txt"
        source.write_bytes(b"synthetic")
        quarantine = Quarantine(self.store, self.root / "q")
        item = quarantine.quarantine_copy(source, confirmed=True)
        quarantine.restore_copy(item["id"], self.root / "back.txt", confirmed=True)
        with self.assertRaises(QuarantineError):
            quarantine.purge_copy(item["id"], confirmed=False)
        quarantine.purge_copy(item["id"], confirmed=True)
        self.assertTrue(source.exists())
        self.assertFalse(Path(item["stored_path"]).exists())
        self.assertEqual(quarantine.items(), [])
        self.assertEqual(quarantine.items(include_purged=True)[0]["state"], "purged")
        actions = [row["action"] for row in reversed(self.store.quarantine_audit_log(item["id"]))]
        self.assertEqual(actions, ["quarantined", "restored", "purged"])
        with self.assertRaises(QuarantineError):
            quarantine.restore_copy(item["id"], self.root / "again.txt", confirmed=True)

    def test_scanner_caps_clean_entries_but_keeps_counters_and_findings(self):
        tree = self.root / "tree"
        tree.mkdir()
        for i in range(5):
            (tree / f"clean{i}.txt").write_text("harmless")
        (tree / "marker.txt").write_bytes(b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE")
        report = scan_path(tree, max_clean_entries=2)
        self.assertEqual(report["files_scanned"], 6)
        self.assertEqual(report["finding_count"], 1)
        self.assertEqual(report["clean_entries_omitted"], 3)
        self.assertEqual(len([f for f in report["files"] if f["status"] == "clean_by_rules"]), 2)
        self.assertTrue(any(f["findings"] for f in report["files"]))

    def test_new_database_gets_current_schema_version_and_indexes(self):
        self.assertEqual(self.store.schema_version(), SCHEMA_VERSION)
        db = sqlite3.connect(self.store.path)
        try:
            indexes = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='index'")}
        finally:
            db.close()
        self.assertIn("idx_scans_started_at", indexes)

    def test_unversioned_database_from_earlier_release_is_adopted_without_data_loss(self):
        path = self.root / "old.sqlite3"
        db = sqlite3.connect(path)
        db.execute("CREATE TABLE preferences (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        db.execute("INSERT INTO preferences VALUES('monitor_poll_interval','5.0')")
        db.commit()
        db.close()  # user_version is 0, as in releases before versioning
        store = HistoryStore(path)
        self.assertEqual(store.schema_version(), SCHEMA_VERSION)
        self.assertEqual(store.get_preference("monitor_poll_interval"), "5.0")
        store.add_quarantine_audit("x", "quarantined")  # table created by migration

    def test_database_from_a_newer_version_is_refused_untouched(self):
        path = self.root / "future.sqlite3"
        db = sqlite3.connect(path)
        db.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
        db.execute("CREATE TABLE marker (x)")
        db.commit()
        db.close()
        with self.assertRaises(StorageError):
            HistoryStore(path)
        db = sqlite3.connect(path)
        try:
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        finally:
            db.close()
        self.assertEqual(tables, {"marker"})

    def _scan_report(self, started_at, path="p"):
        return {"started_at": started_at, "root_path": path, "files_scanned": 1, "finding_count": 0, "error_count": 0, "cancelled": False,
                "files": [{"path": path, "sha256": "a" * 64, "size": 1, "status": "clean_by_rules", "findings": [], "error": None}]}

    def test_retention_removes_old_history_and_alerts_but_keeps_quarantine(self):
        now = datetime(2026, 12, 21, tzinfo=timezone.utc)
        old = (now - timedelta(days=200)).isoformat()
        recent = (now - timedelta(days=10)).isoformat()
        self.store.save_scan(self._scan_report(old, "old"))
        recent_id = self.store.save_scan(self._scan_report(recent, "recent"))
        for when in (old, recent):
            self.store.save_security_alert({"created_at": when, "rule_id": "R", "event_count": 3, "window_seconds": 10.0})
        source = self.root / "q.txt"
        source.write_bytes(b"keep")
        quarantine = Quarantine(self.store, self.root / "q")
        item = quarantine.quarantine_copy(source, confirmed=True)

        result = self.store.apply_retention(180, now=now)

        self.assertEqual(result, {"scans": 1, "alerts": 1})
        self.assertEqual([row["id"] for row in self.store.recent_scans()], [recent_id])
        self.assertEqual(len(self.store.recent_security_alerts()), 1)
        db = sqlite3.connect(self.store.path)
        try:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM scan_files").fetchone()[0], 1)
        finally:
            db.close()
        self.assertEqual(len(quarantine.items()), 1)
        self.assertEqual(len(self.store.quarantine_audit_log(item["id"])), 1)

    def test_retention_zero_keeps_everything_and_invalid_values_are_rejected(self):
        now = datetime(2026, 12, 21, tzinfo=timezone.utc)
        self.store.save_scan(self._scan_report((now - timedelta(days=4000)).isoformat()))
        self.assertEqual(self.store.apply_retention(0, now=now), {"scans": 0, "alerts": 0})
        self.assertEqual(len(self.store.recent_scans()), 1)
        with self.assertRaises(ValueError):
            self.store.apply_retention(7, now=now)

    def test_retention_preference_defaults_and_ignores_garbage(self):
        self.assertEqual(self.store.retention_days(), 180)
        self.store.set_preference("history_retention_days", "365")
        self.assertEqual(self.store.retention_days(), 365)
        self.store.set_preference("history_retention_days", "banana")
        self.assertEqual(self.store.retention_days(), 180)


if __name__ == "__main__":
    unittest.main()
