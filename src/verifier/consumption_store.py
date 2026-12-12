from __future__ import annotations

import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Literal

ConsumptionStatus = Literal["RESERVED", "EXECUTED", "FAILED", "COMPENSATED"]
TokenKind = Literal["decision_token", "authorization_grant"]
_FINAL_STATUSES = frozenset({"EXECUTED", "FAILED", "COMPENSATED"})
_TOKEN_KINDS = frozenset({"decision_token", "authorization_grant"})


class PermissionAlreadyConsumedError(PermissionError):
    """The decision token or grant has already been reserved or spent."""


class AtomicConsumptionStore:
    """Persistent, transactionally atomic, single-use permission ledger."""

    def __init__(self, database_path: str | Path = ":memory:") -> None:
        self.database_path = str(database_path)
        production = os.getenv("BEHAVIORAL_VERIFIER_ENV", "development").lower() in {"production", "prod"}
        if production and self.database_path == ":memory:":
            raise ValueError("AtomicConsumptionStore requires persistent storage in production.")
        if self.database_path != ":memory:":
            Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(
            self.database_path,
            timeout=10.0,
            check_same_thread=False,
            isolation_level=None,
        )
        self._db.row_factory = sqlite3.Row
        if self.database_path != ":memory:":
            self._db.execute("PRAGMA journal_mode = WAL")
            self._db.execute("PRAGMA synchronous = FULL")
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS consumed_permissions (
                token_kind TEXT NOT NULL CHECK(token_kind IN ('decision_token', 'authorization_grant')),
                jti TEXT NOT NULL,
                grant_id TEXT,
                subject_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                action_hash TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('RESERVED', 'EXECUTED', 'FAILED', 'COMPENSATED')),
                reserved_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                request_id TEXT NOT NULL,
                execution_note TEXT,
                PRIMARY KEY (token_kind, jti)
            );
            CREATE UNIQUE INDEX IF NOT EXISTS consumed_permission_grant_id
                ON consumed_permissions(grant_id)
                WHERE token_kind = 'authorization_grant' AND grant_id IS NOT NULL;
            """
        )

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def reserve_once(
        self,
        *,
        token_kind: TokenKind,
        jti: str,
        grant_id: str,
        subject_id: str,
        tenant_id: str,
        action_hash: str,
        expires_at: int,
        request_id: str,
        grant_jti: str | None = None,
        now: int | None = None,
    ) -> None:
        """Reserve an authorization grant and, at execution, its decision-token JTI."""
        if token_kind not in _TOKEN_KINDS:
            raise ValueError("token_kind must be decision_token or authorization_grant")
        if any(not value for value in (jti, grant_id, subject_id, tenant_id, action_hash, request_id)):
            raise ValueError("permission identifiers and action_hash are required")
        current_time = int(time.time()) if now is None else now
        if expires_at <= current_time:
            raise PermissionAlreadyConsumedError("permission is expired")

        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                if token_kind == "authorization_grant":
                    self._insert_permission(
                        token_kind=token_kind,
                        jti=jti,
                        grant_id=grant_id,
                        subject_id=subject_id,
                        tenant_id=tenant_id,
                        action_hash=action_hash,
                        expires_at=expires_at,
                        request_id=request_id,
                        reserved_at=current_time,
                    )
                else:
                    self._insert_permission(
                        token_kind="decision_token",
                        jti=jti,
                        grant_id=grant_id,
                        subject_id=subject_id,
                        tenant_id=tenant_id,
                        action_hash=action_hash,
                        expires_at=expires_at,
                        request_id=request_id,
                        reserved_at=current_time,
                    )
                    self._reserve_grant_row(
                        grant_id=grant_id,
                        grant_jti=grant_jti or grant_id,
                        subject_id=subject_id,
                        tenant_id=tenant_id,
                        action_hash=action_hash,
                        expires_at=expires_at,
                        request_id=request_id,
                        reserved_at=current_time,
                    )
                self._db.commit()
            except sqlite3.IntegrityError as exc:
                self._db.rollback()
                raise PermissionAlreadyConsumedError("permission has already been reserved or consumed") from exc
            except Exception:
                self._db.rollback()
                raise

    def reserve_grant_once(
        self,
        *,
        grant_jti: str,
        grant_id: str,
        subject_id: str,
        tenant_id: str,
        action_hash: str,
        expires_at: int,
        request_id: str,
        now: int | None = None,
    ) -> None:
        self.reserve_once(
            token_kind="authorization_grant",
            jti=grant_jti,
            grant_id=grant_id,
            subject_id=subject_id,
            tenant_id=tenant_id,
            action_hash=action_hash,
            expires_at=expires_at,
            request_id=request_id,
            now=now,
        )

    def is_grant_reserved(self, grant_id: str, *, now: int | None = None) -> bool:
        current_time = int(time.time()) if now is None else now
        with self._lock:
            row = self._db.execute(
                """SELECT 1 FROM consumed_permissions
                   WHERE token_kind='authorization_grant' AND grant_id=? AND expires_at>?""",
                (grant_id, current_time),
            ).fetchone()
        return row is not None

    def get_permission(self, token_kind: TokenKind, jti: str) -> dict[str, object] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM consumed_permissions WHERE token_kind=? AND jti=?",
                (token_kind, jti),
            ).fetchone()
        return dict(row) if row is not None else None

    def finalize_execution(
        self,
        token_kind: TokenKind,
        jti: str,
        status: ConsumptionStatus,
        execution_note: str,
    ) -> None:
        if status not in _FINAL_STATUSES:
            raise ValueError("status must be EXECUTED, FAILED, or COMPENSATED")
        if token_kind not in _TOKEN_KINDS:
            raise ValueError("token_kind must be decision_token or authorization_grant")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                permission = self._db.execute(
                    "SELECT grant_id, request_id, status FROM consumed_permissions WHERE token_kind=? AND jti=?",
                    (token_kind, jti),
                ).fetchone()
                if permission is None or permission["status"] != "RESERVED":
                    raise PermissionAlreadyConsumedError("permission is not in RESERVED state")
                updated = self._db.execute(
                    """UPDATE consumed_permissions SET status=?, execution_note=?
                       WHERE token_kind=? AND jti=? AND status='RESERVED'""",
                    (status, execution_note, token_kind, jti),
                )
                if updated.rowcount != 1:
                    raise PermissionAlreadyConsumedError("permission reservation changed concurrently")
                if token_kind == "decision_token" and permission["grant_id"] is not None:
                    grant_update = self._db.execute(
                        """UPDATE consumed_permissions SET status=?, execution_note=?
                           WHERE token_kind='authorization_grant' AND grant_id=?
                           AND request_id=? AND status='RESERVED'""",
                        (status, execution_note, permission["grant_id"], permission["request_id"]),
                    )
                    if grant_update.rowcount != 1:
                        raise PermissionAlreadyConsumedError("authorization grant reservation is missing")
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise

    def _insert_permission(
        self,
        *,
        token_kind: TokenKind,
        jti: str,
        grant_id: str,
        subject_id: str,
        tenant_id: str,
        action_hash: str,
        expires_at: int,
        request_id: str,
        reserved_at: int,
    ) -> None:
        self._db.execute(
            """INSERT INTO consumed_permissions
               (token_kind, jti, grant_id, subject_id, tenant_id, action_hash,
                status, reserved_at, expires_at, request_id)
               VALUES (?, ?, ?, ?, ?, ?, 'RESERVED', ?, ?, ?)""",
            (
                token_kind,
                jti,
                grant_id,
                subject_id,
                tenant_id,
                action_hash,
                reserved_at,
                expires_at,
                request_id,
            ),
        )

    def _reserve_grant_row(
        self,
        *,
        grant_id: str,
        grant_jti: str,
        subject_id: str,
        tenant_id: str,
        action_hash: str,
        expires_at: int,
        request_id: str,
        reserved_at: int,
    ) -> None:
        row = self._db.execute(
            """SELECT jti, subject_id, tenant_id, action_hash, status, request_id
               FROM consumed_permissions
               WHERE token_kind='authorization_grant'
                 AND (jti=? OR grant_id=?)""",
            (grant_jti, grant_id),
        ).fetchone()
        if row is not None:
            matches_reservation = (
                row["jti"] == grant_jti
                and row["subject_id"] == subject_id
                and row["tenant_id"] == tenant_id
                and row["action_hash"] == action_hash
                and row["status"] == "RESERVED"
                and row["request_id"] == request_id
            )
            if not matches_reservation:
                raise PermissionAlreadyConsumedError("authorization grant has already been reserved or consumed")
            return
        self._insert_permission(
            token_kind="authorization_grant",
            jti=grant_jti,
            grant_id=grant_id,
            subject_id=subject_id,
            tenant_id=tenant_id,
            action_hash=action_hash,
            expires_at=expires_at,
            request_id=request_id,
            reserved_at=reserved_at,
        )
