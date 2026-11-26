"""Tenant-scoped SQLite persistence for Watchdog state and alert delivery."""

from contextlib import contextmanager
from dataclasses import dataclass, replace
from math import isfinite
from pathlib import Path
import secrets
import sqlite3
from urllib.parse import unquote

from .checker import GRADES
from .crypto import decrypt_secret, encrypt_secret
from .privacy import REDACTED, contains_secrets, redact_secrets


MONITOR_QUOTA = 10
INITIAL_LEASE_SECONDS = 300
ALERT_RETRY_SECONDS = 30


class NoLicense(Exception):
    """This chat needs an active Pro license."""


class QuotaExceeded(Exception):
    """This chat has reached its monitor limit."""


@dataclass(frozen=True, slots=True)
class Monitor:
    id: int
    owner: str
    label: str
    url: str
    model: str
    interval_min: int
    next_run_at: float
    last_status: str | None = None
    last_grade: str | None = None
    last_checked_at: float | None = None
    lease_token: str | None = None


@dataclass(frozen=True, slots=True)
class MonitorSummary:
    id: int
    label: str
    interval_min: int
    last_grade: str | None
    last_status: str | None
    last_checked_at: float | None
    consecutive_failures: int
    uptime_pct: float | None


@dataclass(frozen=True, slots=True)
class WatchSummary:
    expiry: int | None
    monitors: tuple[MonitorSummary, ...]


@dataclass(frozen=True, slots=True)
class Alert:
    id: int
    owner: str
    monitor_id: int
    label: str
    action: str
    grade: str
    p0_count: int
    lease_token: str | None


MONITOR_FIELDS = """
    m.id, m.chat_id AS owner, m.label, m.url, m.model, m.interval_min,
    m.next_run_at, m.last_status, m.last_grade, m.last_checked_at, m.lease_token
"""

SCHEMA = """
CREATE TABLE IF NOT EXISTS chat_licenses (
    chat_id TEXT PRIMARY KEY,
    expiry INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS chat_preferences (
    chat_id TEXT PRIMARY KEY,
    lang TEXT NOT NULL CHECK (lang IN ('en', 'zh'))
);
CREATE TABLE IF NOT EXISTS monitors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id TEXT NOT NULL REFERENCES chat_licenses(chat_id),
    label TEXT NOT NULL,
    url TEXT NOT NULL,
    model TEXT NOT NULL,
    api_key TEXT NOT NULL,
    interval_min INTEGER NOT NULL CHECK (interval_min > 0),
    next_run_at REAL NOT NULL,
    last_status TEXT,
    last_grade TEXT,
    last_checked_at REAL,
    last_alert_at REAL,
    lease_until REAL NOT NULL DEFAULT 0,
    lease_token TEXT,
    UNIQUE (chat_id, id)
);
CREATE INDEX IF NOT EXISTS monitors_due ON monitors(next_run_at);
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY,
    chat_id TEXT NOT NULL,
    monitor_id INTEGER NOT NULL,
    checked_at REAL NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PASS', 'FAIL')),
    grade TEXT NOT NULL,
    p0_count INTEGER NOT NULL,
    ttft_ms REAL,
    FOREIGN KEY (chat_id, monitor_id) REFERENCES monitors(chat_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS runs_by_monitor ON runs(chat_id, monitor_id, checked_at);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id TEXT NOT NULL,
    monitor_id INTEGER NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('FAIL', 'RECOVERED')),
    grade TEXT NOT NULL,
    p0_count INTEGER NOT NULL,
    next_attempt_at REAL NOT NULL,
    lease_until REAL NOT NULL DEFAULT 0,
    lease_token TEXT,
    FOREIGN KEY (chat_id, monitor_id) REFERENCES monitors(chat_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS alerts_by_monitor ON alerts(chat_id, monitor_id, id);
"""


class Store:
    def __init__(self, path: str | Path, secret: bytes):
        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._secret = secret
        with self._connect() as db:
            mode = db.execute("PRAGMA journal_mode = WAL").fetchone()[0]
            if mode != "wal":
                raise sqlite3.OperationalError("The monitor store requires SQLite WAL mode.")
            db.executescript(SCHEMA)

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys = ON")
            with db:
                yield db
        finally:
            db.close()

    def get_lang(self, owner: str) -> str:
        with self._connect() as db:
            row = db.execute("SELECT lang FROM chat_preferences WHERE chat_id = ?", (owner,)).fetchone()
        return row["lang"] if row else "en"

    def set_lang(self, owner: str, lang: str) -> None:
        with self._connect() as db:
            db.execute(
                """INSERT INTO chat_preferences (chat_id, lang) VALUES (?, ?)
                   ON CONFLICT(chat_id) DO UPDATE SET lang = excluded.lang""",
                (owner, lang),
            )

    def activate(self, owner: str, expiry: int) -> int:
        with self._connect() as db:
            row = db.execute(
                """INSERT INTO chat_licenses (chat_id, expiry) VALUES (?, ?)
                   ON CONFLICT(chat_id) DO UPDATE SET expiry = MAX(expiry, excluded.expiry)
                   RETURNING expiry""",
                (owner, expiry),
            ).fetchone()
        return row["expiry"]

    def license_expiry(self, owner: str) -> int | None:
        with self._connect() as db:
            row = db.execute("SELECT expiry FROM chat_licenses WHERE chat_id = ?", (owner,)).fetchone()
        return row["expiry"] if row else None

    def add_monitor(
        self, owner: str, label: str, url: str, model: str, api_key: str, interval_min: int, now: float,
    ) -> Monitor:
        metadata = (label, url, model)
        fields = (*metadata, *(unquote(field) for field in metadata))
        if not api_key or any(api_key in field for field in fields) or any(map(contains_secrets, metadata)):
            raise ValueError("Supply the credential only in the API key field.")
        next_run_at = now + interval_min * 60
        token = secrets.token_hex(16)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            license_row = db.execute("SELECT expiry FROM chat_licenses WHERE chat_id = ?", (owner,)).fetchone()
            if not license_row or license_row["expiry"] <= now:
                raise NoLicense
            rows = db.execute("SELECT id, api_key FROM monitors WHERE chat_id = ?", (owner,)).fetchall()
            if len(rows) >= MONITOR_QUOTA:
                raise QuotaExceeded
            keys = self._owned_keys(owner, rows)
            if any(key in field for key in keys.values() if key for field in fields):
                raise ValueError("Supply the credential only in the API key field.")
            insert = db.execute(
                """INSERT INTO monitors (chat_id, label, url, model, api_key, interval_min,
                                         next_run_at, lease_until, lease_token)
                   VALUES (?, ?, ?, ?, '', ?, ?, ?, ?)""",
                (owner, label, url, model, interval_min, next_run_at, now + INITIAL_LEASE_SECONDS, token),
            )
            monitor_id = insert.lastrowid
            encrypted = encrypt_secret(self._secret, api_key, context=self._key_context(owner, monitor_id))
            db.execute(
                "UPDATE monitors SET api_key = ? WHERE chat_id = ? AND id = ?",
                (encrypted, owner, monitor_id),
            )
        return Monitor(monitor_id, owner, label, url, model, interval_min, next_run_at, lease_token=token)

    def list_monitors(self, owner: str) -> list[Monitor]:
        with self._connect() as db:
            rows = db.execute(
                f"SELECT {MONITOR_FIELDS} FROM monitors AS m WHERE m.chat_id = ? ORDER BY m.id",
                (owner,),
            ).fetchall()
        return [Monitor(**row) for row in rows]

    def watch_summary(self, owner: str) -> WatchSummary:
        with self._connect() as db:
            rows = db.execute(
                """WITH history AS (
                       SELECT monitor_id, COUNT(*) AS total_runs, SUM(status = 'PASS') AS passed_runs,
                              MAX(CASE WHEN status = 'PASS' THEN id END) AS last_pass_id
                       FROM runs WHERE chat_id = ? GROUP BY monitor_id
                   )
                   SELECT l.expiry, m.id, m.label, m.api_key, m.interval_min,
                          m.last_grade, m.last_status, m.last_checked_at,
                          h.total_runs, h.passed_runs,
                          CASE WHEN m.last_status = 'FAIL' THEN (
                              SELECT COUNT(*) FROM runs AS r WHERE r.chat_id = l.chat_id AND r.monitor_id = m.id
                              AND r.status = 'FAIL' AND r.id > COALESCE(h.last_pass_id, 0)
                          ) ELSE 0 END AS consecutive_failures
                   FROM chat_licenses AS l
                   LEFT JOIN monitors AS m ON m.chat_id = l.chat_id
                   LEFT JOIN history AS h ON h.monitor_id = m.id
                   WHERE l.chat_id = ? ORDER BY m.id""",
                (owner, owner),
            ).fetchall()
        monitor_rows = [row for row in rows if row["id"] is not None]
        labels = self._safe_labels(owner, monitor_rows)
        summaries = []
        for row in monitor_rows:
            grade, status, checked = row["last_grade"], row["last_status"], row["last_checked_at"]
            total = row["total_runs"]
            summaries.append(MonitorSummary(
                row["id"], labels[row["id"]], row["interval_min"],
                grade if grade in GRADES else None,
                status if status in {"PASS", "FAIL"} else None,
                checked if isinstance(checked, (int, float)) and isfinite(checked) else None,
                row["consecutive_failures"], 100 * row["passed_runs"] / total if total else None,
            ))
        return WatchSummary(rows[0]["expiry"] if rows else None, tuple(summaries))

    def _owned_keys(self, owner: str, rows: list[sqlite3.Row]) -> dict[int, str]:
        keys = {}
        for row in rows:
            monitor_id = row["id"]
            try:
                keys[monitor_id] = decrypt_secret(self._secret, row["api_key"],
                                                  context=self._key_context(owner, monitor_id))
            except ValueError:
                # An unreadable row cannot supply an authenticated credential.
                continue
        return keys

    def _safe_labels(self, owner: str, rows: list[sqlite3.Row]) -> dict[int, str]:
        keys = self._owned_keys(owner, rows)
        envelopes = {row["api_key"] for row in rows if isinstance(row["api_key"], str)}
        credentials = sorted(filter(None, {*keys.values(), *envelopes}), key=len, reverse=True)

        def redact(text: str) -> str:
            for credential in credentials:
                text = text.replace(credential, REDACTED)
            return redact_secrets(text)

        labels = {}
        for row in rows:
            monitor_id, label = row["id"], row["label"]
            # A legacy label may contain its own unreadable key. Hide the entire label in that case.
            if not keys.get(monitor_id) or not isinstance(label, str):
                labels[monitor_id] = REDACTED
                continue
            label = redact(label)
            decoded = unquote(label)
            sanitized = redact(decoded)
            if sanitized != decoded:
                label = sanitized
            printable = "".join(char if char.isprintable() else " " for char in label)
            labels[monitor_id] = " ".join(redact(printable).split())[:80] or REDACTED
        return labels

    def remove_monitor(self, owner: str, monitor_id: int) -> bool:
        # Telegram users can submit arbitrarily large integers. SQLite IDs are signed 64 bit.
        if not 0 < monitor_id <= 2**63 - 1:
            return False
        with self._connect() as db:
            result = db.execute("DELETE FROM monitors WHERE chat_id = ? AND id = ?", (owner, monitor_id))
        return result.rowcount > 0

    @staticmethod
    def _key_context(owner: str, monitor_id: int) -> str:
        return f"bot/monitors/{monitor_id}/{owner}"

    def read_key(self, monitor: Monitor) -> str:
        with self._connect() as db:
            row = db.execute(
                "SELECT api_key FROM monitors WHERE chat_id = ? AND id = ?",
                (monitor.owner, monitor.id),
            ).fetchone()
        if not row:
            raise ValueError("Monitor no longer exists.")
        return decrypt_secret(self._secret, row["api_key"], context=self._key_context(monitor.owner, monitor.id))

    def claim_due(self, now: float, lease_seconds: int = 300, *, limit: int = 1) -> list[Monitor]:
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute(
                f"""SELECT {MONITOR_FIELDS} FROM monitors AS m
                    JOIN chat_licenses AS l ON l.chat_id = m.chat_id
                    WHERE m.next_run_at <= ? AND m.lease_until <= ? AND l.expiry > ?
                    ORDER BY m.next_run_at, m.id LIMIT ?""",
                (now, now, now, limit),
            ).fetchall()
            claimed = []
            for row in rows:
                monitor = Monitor(**row)
                token = secrets.token_hex(16)
                db.execute(
                    "UPDATE monitors SET lease_until = ?, lease_token = ? WHERE chat_id = ? AND id = ?",
                    (now + lease_seconds, token, monitor.owner, monitor.id),
                )
                claimed.append(replace(monitor, lease_token=token))
        return claimed

    def record_run(self, monitor: Monitor, result, now: float, cooldown: int, *, initial: bool = False) -> str | None:
        owner = monitor.owner
        monitor_id = monitor.id
        status = "PASS" if result.passed else "FAIL"
        action = None
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                """SELECT last_status, last_alert_at FROM monitors
                   WHERE chat_id = ? AND id = ? AND lease_token = ?""",
                (owner, monitor_id, monitor.lease_token),
            ).fetchone()
            if not row:
                return None

            last_alert_at = row["last_alert_at"]
            if not initial:
                if status == "PASS" and row["last_status"] == "FAIL":
                    action = "RECOVERED"
                    last_alert_at = None
                elif status == "FAIL" and (last_alert_at is None or now - last_alert_at >= cooldown):
                    pending = db.execute(
                        "SELECT action FROM alerts WHERE chat_id = ? AND monitor_id = ? ORDER BY id DESC LIMIT 1",
                        (owner, monitor_id),
                    ).fetchone()
                    if not pending or pending["action"] != "FAIL":
                        action = "FAIL"
                        last_alert_at = now

            db.execute(
                """INSERT INTO runs (chat_id, monitor_id, checked_at, status, grade, p0_count, ttft_ms)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (owner, monitor_id, now, status, result.grade, result.p0_count, result.ttft_ms),
            )
            next_run_at = monitor.next_run_at if initial else now + monitor.interval_min * 60
            db.execute(
                """UPDATE monitors SET last_status = ?, last_grade = ?, last_checked_at = ?, last_alert_at = ?,
                                       next_run_at = ?, lease_until = 0, lease_token = NULL
                   WHERE chat_id = ? AND id = ?""",
                (status, result.grade, now, last_alert_at, next_run_at, owner, monitor_id),
            )
            if action:
                db.execute(
                    """INSERT INTO alerts (chat_id, monitor_id, action, grade, p0_count, next_attempt_at)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (owner, monitor_id, action, result.grade, result.p0_count, now),
                )
        return action

    def claim_alert(self, now: float, lease_seconds: int = 60) -> Alert | None:
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                """SELECT a.id, a.chat_id AS owner, a.monitor_id, a.action,
                          a.grade, a.p0_count, a.lease_token
                   FROM alerts AS a
                   JOIN monitors AS m ON m.chat_id = a.chat_id AND m.id = a.monitor_id
                   JOIN chat_licenses AS l ON l.chat_id = a.chat_id
                   WHERE a.next_attempt_at <= ? AND a.lease_until <= ? AND l.expiry > ?
                     AND NOT EXISTS (
                         SELECT 1 FROM alerts AS previous
                         WHERE previous.chat_id = a.chat_id AND previous.monitor_id = a.monitor_id
                           AND previous.id < a.id
                     )
                   ORDER BY a.id LIMIT 1""",
                (now, now, now),
            ).fetchone()
            if not row:
                return None
            labels = db.execute("SELECT id, label, api_key FROM monitors WHERE chat_id = ?", (row["owner"],)).fetchall()
            token = secrets.token_hex(16)
            db.execute(
                "UPDATE alerts SET lease_until = ?, lease_token = ? WHERE chat_id = ? AND monitor_id = ? AND id = ?",
                (now + lease_seconds, token, row["owner"], row["monitor_id"], row["id"]),
            )
        label = self._safe_labels(row["owner"], labels)[row["monitor_id"]]
        return Alert(**dict(row, label=label, lease_token=token))

    def ack_alert(self, alert: Alert, now: float, delivered: bool) -> None:
        scope = (alert.owner, alert.monitor_id, alert.id, alert.lease_token)
        with self._connect() as db:
            if delivered:
                deleted = db.execute(
                    "DELETE FROM alerts WHERE chat_id = ? AND monitor_id = ? AND id = ? AND lease_token = ?", scope,
                )
                if deleted.rowcount and alert.action == "FAIL":
                    # Measure the cooldown from delivery once a retry reaches the owner.
                    db.execute(
                        """UPDATE monitors SET last_alert_at = MAX(last_alert_at, ?)
                           WHERE chat_id = ? AND id = ? AND last_status = 'FAIL'
                             AND NOT EXISTS (SELECT 1 FROM alerts WHERE chat_id = ? AND monitor_id = ?)""",
                        (now, alert.owner, alert.monitor_id, alert.owner, alert.monitor_id),
                    )
            else:
                db.execute(
                    """UPDATE alerts SET lease_until = 0, lease_token = NULL, next_attempt_at = ?
                       WHERE chat_id = ? AND monitor_id = ? AND id = ? AND lease_token = ?""",
                    (now + ALERT_RETRY_SECONDS, *scope),
                )
