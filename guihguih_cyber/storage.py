"""SQLite scan history, stored in the user's local application data directory."""

import os
import sqlite3
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

RETENTION_CHOICES = (0, 30, 90, 180, 365)  # days; 0 keeps everything
DEFAULT_RETENTION_DAYS = 180


class StorageError(RuntimeError):
    pass


# Each migration brings the database from version N to N+1 (list index + 1).
# Never edit a released migration: append a new one. Statements must be
# idempotent where a pre-versioning database (user_version 0) may already
# hold the objects.
MIGRATIONS: tuple[tuple[str, ...], ...] = (
    # 1: baseline schema (also adopts databases created before versioning)
    (
        "CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, started_at TEXT NOT NULL, root_path TEXT NOT NULL, files_scanned INTEGER NOT NULL, findings INTEGER NOT NULL, errors INTEGER NOT NULL, cancelled INTEGER NOT NULL)",
        "CREATE TABLE IF NOT EXISTS scan_files (id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL REFERENCES scans(id), path TEXT NOT NULL, sha256 TEXT, size INTEGER NOT NULL, status TEXT NOT NULL, findings_json TEXT NOT NULL, error TEXT)",
        "CREATE TABLE IF NOT EXISTS quarantine (id TEXT PRIMARY KEY, original_path TEXT NOT NULL, stored_path TEXT NOT NULL, sha256 TEXT NOT NULL, created_at TEXT NOT NULL, state TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS quarantine_audit (id INTEGER PRIMARY KEY, created_at TEXT NOT NULL, item_id TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS preferences (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS security_alerts (id INTEGER PRIMARY KEY, created_at TEXT NOT NULL, rule_id TEXT NOT NULL, event_count INTEGER NOT NULL, window_seconds REAL NOT NULL)",
    ),
    # 2: indexes used by the retention cleanup and history lookups
    (
        "CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at)",
        "CREATE INDEX IF NOT EXISTS idx_scan_files_scan_id ON scan_files(scan_id)",
        "CREATE INDEX IF NOT EXISTS idx_security_alerts_created_at ON security_alerts(created_at)",
    ),
    # 3: how each quarantined copy is protected; existing copies are plaintext
    ("ALTER TABLE quarantine ADD COLUMN encryption TEXT NOT NULL DEFAULT 'none'",),
    # 4: files the user marked as trusted; the sweep never touches a matching SHA-256
    ("CREATE TABLE IF NOT EXISTS allowlist (sha256 TEXT PRIMARY KEY, path TEXT NOT NULL, added_at TEXT NOT NULL)",),
)
SCHEMA_VERSION = len(MIGRATIONS)


def default_db_path() -> Path:
    if os.name == "nt":
        root = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local"))
    elif sys.platform == "darwin":
        root = Path.home() / "Library/Application Support"
    else:
        root = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share"))
    return root / "GuihGuihCyber" / "history.sqlite3"


class HistoryStore:
    def __init__(self, path: Path | str | None = None):
        self.path = Path(path) if path else default_db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self):
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self):
        # Autocommit mode so each migration controls its own transaction.
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            current = db.execute("PRAGMA user_version").fetchone()[0]
            if current > SCHEMA_VERSION:
                raise StorageError(
                    f"O banco de dados é da versão {current}, mais nova que a suportada ({SCHEMA_VERSION}). "
                    "Atualize o GuihGuih Cyber; o banco não foi alterado."
                )
            for version in range(current, SCHEMA_VERSION):
                db.execute("BEGIN IMMEDIATE")
                try:
                    # Another process may have migrated while we waited for the lock.
                    if db.execute("PRAGMA user_version").fetchone()[0] > version:
                        db.execute("ROLLBACK")
                        continue
                    for statement in MIGRATIONS[version]:
                        db.execute(statement)
                    db.execute(f"PRAGMA user_version = {version + 1}")
                    db.execute("COMMIT")
                except Exception:
                    db.execute("ROLLBACK")
                    raise
        finally:
            db.close()

    def schema_version(self) -> int:
        db = self._connect()
        try:
            return db.execute("PRAGMA user_version").fetchone()[0]
        finally:
            db.close()

    def retention_days(self) -> int:
        raw = self.get_preference("history_retention_days", str(DEFAULT_RETENTION_DAYS))
        try:
            days = int(raw or DEFAULT_RETENTION_DAYS)
        except ValueError:
            return DEFAULT_RETENTION_DAYS
        return days if days in RETENTION_CHOICES else DEFAULT_RETENTION_DAYS

    def apply_retention(self, days: int | None = None, now: datetime | None = None) -> dict:
        """Delete scan history and security alerts older than ``days`` (0 = keep all).

        The quarantine table and its audit trail are never touched: they
        describe files that may still be restorable.
        """
        days = self.retention_days() if days is None else days
        if days not in RETENTION_CHOICES:
            raise ValueError("Período de retenção inválido")
        result = {"scans": 0, "alerts": 0}
        if days == 0:
            return result
        cutoff = ((now or datetime.now(UTC)) - timedelta(days=days)).isoformat()
        db = self._connect()
        try:
            db.execute("DELETE FROM scan_files WHERE scan_id IN (SELECT id FROM scans WHERE started_at < ?)", (cutoff,))
            result["scans"] = db.execute("DELETE FROM scans WHERE started_at < ?", (cutoff,)).rowcount
            result["alerts"] = db.execute("DELETE FROM security_alerts WHERE created_at < ?", (cutoff,)).rowcount
            db.commit()
        finally:
            db.close()
        return result

    def save_scan(self, report: dict) -> int:
        import json
        db = self._connect()
        try:
            cursor = db.execute("INSERT INTO scans(started_at,root_path,files_scanned,findings,errors,cancelled) VALUES(?,?,?,?,?,?)", (report["started_at"], report["root_path"], report["files_scanned"], report["finding_count"], report["error_count"], int(report["cancelled"])))
            scan_id = cursor.lastrowid
            for item in report["files"]:
                db.execute("INSERT INTO scan_files(scan_id,path,sha256,size,status,findings_json,error) VALUES(?,?,?,?,?,?,?)", (scan_id, item["path"], item["sha256"], item["size"], item["status"], json.dumps(item["findings"], ensure_ascii=False), item["error"]))
            db.commit()
            return int(scan_id)
        finally:
            db.close()

    def recent_scans(self, limit: int = 20) -> list[dict]:
        db = self._connect()
        try:
            rows = db.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [dict(row) for row in rows]
        finally:
            db.close()

    def add_quarantine_audit(self, item_id: str, action: str, detail: str = "") -> None:
        from datetime import datetime
        db = self._connect()
        try:
            db.execute(
                "INSERT INTO quarantine_audit(created_at, item_id, action, detail) VALUES(?, ?, ?, ?)",
                (datetime.now(UTC).isoformat(), item_id, action, detail),
            )
            db.commit()
        finally:
            db.close()

    def quarantine_audit_log(self, item_id: str | None = None, limit: int = 200) -> list[dict]:
        db = self._connect()
        try:
            if item_id is None:
                rows = db.execute("SELECT * FROM quarantine_audit ORDER BY id DESC LIMIT ?", (limit,))
            else:
                rows = db.execute("SELECT * FROM quarantine_audit WHERE item_id = ? ORDER BY id DESC LIMIT ?", (item_id, limit))
            return [dict(row) for row in rows.fetchall()]
        finally:
            db.close()

    def allow_hash(self, sha256: str, path: str) -> None:
        db = self._connect()
        try:
            db.execute(
                "INSERT INTO allowlist(sha256, path, added_at) VALUES(?, ?, ?) ON CONFLICT(sha256) DO NOTHING",
                (sha256.lower(), path, datetime.now(UTC).isoformat()),
            )
            db.commit()
        finally:
            db.close()

    def remove_allowed(self, sha256: str) -> None:
        db = self._connect()
        try:
            db.execute("DELETE FROM allowlist WHERE sha256 = ?", (sha256.lower(),))
            db.commit()
        finally:
            db.close()

    def allowed_hashes(self) -> set[str]:
        db = self._connect()
        try:
            return {row["sha256"] for row in db.execute("SELECT sha256 FROM allowlist")}
        finally:
            db.close()

    def allowlist(self) -> list[dict]:
        db = self._connect()
        try:
            return [dict(row) for row in db.execute("SELECT * FROM allowlist ORDER BY added_at DESC")]
        finally:
            db.close()

    def get_preference(self, key: str, default: str | None = None) -> str | None:
        db = self._connect()
        try:
            row = db.execute("SELECT value FROM preferences WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else default
        finally:
            db.close()

    def set_preference(self, key: str, value: str) -> None:
        db = self._connect()
        try:
            db.execute(
                "INSERT INTO preferences(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )
            db.commit()
        finally:
            db.close()

    def save_security_alert(self, alert: dict) -> int:
        db = self._connect()
        try:
            cursor = db.execute(
                "INSERT INTO security_alerts(created_at, rule_id, event_count, window_seconds) "
                "VALUES(?, ?, ?, ?)",
                (alert["created_at"], alert["rule_id"], alert["event_count"], alert["window_seconds"]),
            )
            db.commit()
            return int(cursor.lastrowid)
        finally:
            db.close()

    def recent_security_alerts(self, limit: int = 50) -> list[dict]:
        db = self._connect()
        try:
            rows = db.execute(
                "SELECT * FROM security_alerts ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            db.close()
