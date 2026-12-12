from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def canonical_arguments_hash(arguments: dict[str, Any]) -> str:
    encoded = json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class AuditEvent:
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    reason_code: str = "verification_completed"
    timestamp_utc: str = field(default_factory=_utc_now)
    request_id: str | None = None
    subject_id: str | None = None
    session_id: str | None = None
    tool_name: str | None = None
    args_sha256: str | None = None
    decision: str = "UNKNOWN"
    authorized: bool = False
    deterministic_checks: tuple[str, ...] = ()
    violations: tuple[str, ...] = ()
    reconciliation_status: str = "not_applicable"


def _hash_entry(entry: dict[str, Any]) -> str:
    canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ChainedAuditLog:
    """SQLite append-only audit ledger with a verifiable SHA-256 hash chain."""

    def __init__(self, database_path: str | Path = ":memory:") -> None:
        self.database_path = str(database_path)
        if self.database_path != ":memory:":
            Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._connection = sqlite3.connect(self.database_path, timeout=5.0, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        if self.database_path != ":memory:":
            self._connection.execute("PRAGMA journal_mode = WAL")
        self._connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                seq INTEGER PRIMARY KEY,
                timestamp_utc TEXT NOT NULL,
                event_id TEXT NOT NULL UNIQUE,
                reason_code TEXT NOT NULL,
                request_id TEXT,
                subject_id TEXT,
                session_id TEXT,
                tool_name TEXT,
                args_sha256 TEXT,
                decision TEXT NOT NULL,
                authorized INTEGER NOT NULL CHECK (authorized IN (0, 1)),
                deterministic_checks_json TEXT NOT NULL,
                violations_json TEXT NOT NULL,
                reconciliation_status TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_chain_state (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                last_seq INTEGER NOT NULL,
                last_hash TEXT NOT NULL
            );
            INSERT OR IGNORE INTO audit_chain_state (singleton, last_seq, last_hash)
            VALUES (1, 0, '0000000000000000000000000000000000000000000000000000000000000000');
            CREATE TRIGGER IF NOT EXISTS audit_events_no_update
            BEFORE UPDATE ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'audit_events is append-only');
            END;
            CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
            BEFORE DELETE ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'audit_events is append-only');
            END;
            """
        )
        self._connection.commit()

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def record(self, event: AuditEvent) -> int:
        return self.append(event)

    def append(self, event: AuditEvent) -> int:
        if not isinstance(event, AuditEvent):
            raise TypeError("event must be an AuditEvent")
        checks = json.dumps(list(event.deterministic_checks), separators=(",", ":"), ensure_ascii=False)
        violations = json.dumps(list(event.violations), separators=(",", ":"), ensure_ascii=False)
        fields = {
            "timestamp_utc": event.timestamp_utc,
            "event_id": event.event_id,
            "reason_code": event.reason_code,
            "request_id": event.request_id,
            "subject_id": event.subject_id,
            "session_id": event.session_id,
            "tool_name": event.tool_name,
            "args_sha256": event.args_sha256,
            "decision": event.decision,
            "authorized": bool(event.authorized),
            "deterministic_checks": list(event.deterministic_checks),
            "violations": list(event.violations),
            "reconciliation_status": event.reconciliation_status,
        }
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                latest = self._connection.execute(
                    "SELECT seq, entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                sequence = 1 if latest is None else int(latest["seq"]) + 1
                previous_hash = "0" * 64 if latest is None else str(latest["entry_hash"])
                entry = {"seq": sequence, **fields, "prev_hash": previous_hash}
                entry_hash = _hash_entry(entry)
                self._connection.execute(
                    """
                    INSERT INTO audit_events (
                        seq, timestamp_utc, event_id, reason_code, request_id, subject_id,
                        session_id, tool_name, args_sha256, decision, authorized,
                        deterministic_checks_json, violations_json, reconciliation_status,
                        prev_hash, entry_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        sequence,
                        event.timestamp_utc,
                        event.event_id,
                        event.reason_code,
                        event.request_id,
                        event.subject_id,
                        event.session_id,
                        event.tool_name,
                        event.args_sha256,
                        event.decision,
                        int(event.authorized),
                        checks,
                        violations,
                        event.reconciliation_status,
                        previous_hash,
                        entry_hash,
                    ),
                )
                self._connection.execute(
                    "UPDATE audit_chain_state SET last_seq = ?, last_hash = ? WHERE singleton = 1",
                    (sequence, entry_hash),
                )
                self._connection.commit()
                return sequence
            except Exception:
                self._connection.rollback()
                raise

    def verify_audit_chain(self) -> bool:
        with self._lock:
            rows = self._connection.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()
            anchor = self._connection.execute(
                "SELECT last_seq, last_hash FROM audit_chain_state WHERE singleton = 1"
            ).fetchone()
        if anchor is None:
            return False
        expected_sequence = 1
        previous_hash = "0" * 64
        for row in rows:
            try:
                entry = {
                    "seq": int(row["seq"]),
                    "timestamp_utc": row["timestamp_utc"],
                    "event_id": row["event_id"],
                    "reason_code": row["reason_code"],
                    "request_id": row["request_id"],
                    "subject_id": row["subject_id"],
                    "session_id": row["session_id"],
                    "tool_name": row["tool_name"],
                    "args_sha256": row["args_sha256"],
                    "decision": row["decision"],
                    "authorized": bool(row["authorized"]),
                    "deterministic_checks": json.loads(row["deterministic_checks_json"]),
                    "violations": json.loads(row["violations_json"]),
                    "reconciliation_status": row["reconciliation_status"],
                    "prev_hash": row["prev_hash"],
                }
                if entry["seq"] != expected_sequence or entry["prev_hash"] != previous_hash:
                    return False
                if _hash_entry(entry) != row["entry_hash"]:
                    return False
            except (TypeError, ValueError, json.JSONDecodeError):
                return False
            previous_hash = str(row["entry_hash"])
            expected_sequence += 1
        last_sequence = expected_sequence - 1
        return int(anchor["last_seq"]) == last_sequence and str(anchor["last_hash"]) == previous_hash

    def entries(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._connection.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()
        return [
            {
                **dict(row),
                "deterministic_checks": json.loads(row["deterministic_checks_json"]),
                "violations": json.loads(row["violations_json"]),
                "authorized": bool(row["authorized"]),
            }
            for row in rows
        ]


def verify_audit_chain(database_path: str | Path) -> bool:
    if str(database_path) != ":memory:" and not Path(database_path).is_file():
        return False
    ledger = ChainedAuditLog(database_path)
    try:
        return ledger.verify_audit_chain()
    finally:
        ledger.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify the Hypostar audit hash chain.")
    parser.add_argument("--database", required=True, help="Path to the SQLite audit database")
    args = parser.parse_args()
    valid = verify_audit_chain(args.database)
    print("Audit chain valid." if valid else "Audit chain verification failed.")
    return 0 if valid else 1


if __name__ == "__main__":
    sys.exit(main())
