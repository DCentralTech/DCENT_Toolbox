# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""SQLite-backed append-only audit log for rule fires.

Schema::

    CREATE TABLE rule_fires (
        id           INTEGER PRIMARY KEY,
        rule_id      TEXT NOT NULL,
        fired_at     TIMESTAMP NOT NULL,    -- ISO-8601 UTC
        target_ip    TEXT,
        action_type  TEXT,
        action_result TEXT,                  -- success / failed / safety_blocked
        error        TEXT
    );
    CREATE INDEX idx_rule_fires_rule_id ON rule_fires(rule_id);
    CREATE INDEX idx_rule_fires_fired_at ON rule_fires(fired_at);

The audit log is **append-only**: there is no public ``update`` /
``delete`` API. Operators who need to purge old rows can use SQLite
directly, but the CLI never offers a destructive command — losing
operator history is a compliance hazard for fleet ops.

Default DB path: ``~/.dcent/rules-audit.db`` (created on first use).
"""

from __future__ import annotations

import datetime as _dt
import os
import sqlite3
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

DEFAULT_DB_NAME = "rules-audit.db"


def default_audit_db_path() -> Path:
    home = os.environ.get("DCENT_HOME") or os.path.expanduser("~")
    return Path(home) / ".dcent" / DEFAULT_DB_NAME


@dataclass
class AuditRecord:
    """One row from ``rule_fires``."""

    id: int
    rule_id: str
    fired_at: str  # ISO-8601 UTC
    target_ip: Optional[str]
    action_type: Optional[str]
    action_result: Optional[str]
    error: Optional[str]

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "fired_at": self.fired_at,
            "target_ip": self.target_ip,
            "action_type": self.action_type,
            "action_result": self.action_result,
            "error": self.error,
        }


_SCHEMA = """
CREATE TABLE IF NOT EXISTS rule_fires (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id       TEXT    NOT NULL,
    fired_at      TEXT    NOT NULL,
    target_ip     TEXT,
    action_type   TEXT,
    action_result TEXT,
    error         TEXT
);
CREATE INDEX IF NOT EXISTS idx_rule_fires_rule_id  ON rule_fires(rule_id);
CREATE INDEX IF NOT EXISTS idx_rule_fires_fired_at ON rule_fires(fired_at);
"""


class AuditLog:
    """Thread-safe append-only audit log."""

    def __init__(self, db_path: Optional[os.PathLike] = None) -> None:
        self._db_path = Path(db_path) if db_path else default_audit_db_path()
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._ensure_schema()

    @property
    def db_path(self) -> Path:
        return self._db_path

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _ensure_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(_SCHEMA)
            conn.commit()

    def record(
        self,
        *,
        rule_id: str,
        target_ip: Optional[str],
        action_type: Optional[str],
        success: bool,
        detail: Optional[str] = None,
        error: Optional[str] = None,
        fired_at: Optional[str] = None,
    ) -> int:
        """Append one row. Returns the rowid.

        ``action_result`` is derived: ``"success"`` if success else
        ``"failed"``. If ``error`` indicates a safety block, the result
        is recorded as ``"safety_blocked"`` so operators can grep for it.
        """

        if fired_at is None:
            fired_at = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")
        if success:
            result = "success"
        elif error and "safety" in error.lower():
            result = "safety_blocked"
        else:
            result = "failed"

        error_str = error or detail or None
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO rule_fires "
                "(rule_id, fired_at, target_ip, action_type, action_result, error) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (rule_id, fired_at, target_ip, action_type, result, error_str),
            )
            conn.commit()
            return int(cur.lastrowid or 0)

    def query(
        self,
        *,
        rule_id: Optional[str] = None,
        limit: int = 100,
        since: Optional[str] = None,
    ) -> list[AuditRecord]:
        """Return rows newest-first, optionally filtered by rule_id / since."""

        clauses: list[str] = []
        args: list[object] = []
        if rule_id:
            clauses.append("rule_id = ?")
            args.append(rule_id)
        if since:
            clauses.append("fired_at >= ?")
            args.append(since)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = (
            "SELECT id, rule_id, fired_at, target_ip, action_type, action_result, error "
            "FROM rule_fires"
            f"{where} ORDER BY id DESC LIMIT ?"
        )
        args.append(int(max(1, limit)))
        with self._lock, self._connect() as conn:
            rows = conn.execute(sql, args).fetchall()
        return [
            AuditRecord(
                id=row["id"],
                rule_id=row["rule_id"],
                fired_at=row["fired_at"],
                target_ip=row["target_ip"],
                action_type=row["action_type"],
                action_result=row["action_result"],
                error=row["error"],
            )
            for row in rows
        ]

    def count(self, *, rule_id: Optional[str] = None) -> int:
        sql = "SELECT COUNT(*) AS c FROM rule_fires"
        args: list[object] = []
        if rule_id:
            sql += " WHERE rule_id = ?"
            args.append(rule_id)
        with self._lock, self._connect() as conn:
            row = conn.execute(sql, args).fetchone()
        return int(row["c"]) if row else 0

    def last_fired_for(self, rule_id: str) -> Optional[AuditRecord]:
        """Return the most-recent row for ``rule_id`` (any outcome), or None."""

        rows = self.query(rule_id=rule_id, limit=1)
        return rows[0] if rows else None


__all__ = ["AuditLog", "AuditRecord", "default_audit_db_path"]
