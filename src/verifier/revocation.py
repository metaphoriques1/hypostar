from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path

from .identity import SubjectIdentity, VerifiedSubject

_REVOCABLE_KINDS = frozenset({"subject_id", "agent_id", "session_id", "jti", "grant_id"})


class RevocationRegistry:
    """Thread-safe persistent revocation checks for verified subject assertions."""

    def __init__(self, database_path: str | Path = ":memory:") -> None:
        self.database_path = str(database_path)
        if self.database_path != ":memory:":
            Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._connection = sqlite3.connect(self.database_path, timeout=5.0, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA foreign_keys = ON")
        if self.database_path != ":memory:":
            self._connection.execute("PRAGMA journal_mode = WAL")
        self._connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS revoked_entities (
                kind TEXT NOT NULL,
                identifier TEXT NOT NULL,
                revoked_at INTEGER NOT NULL,
                reason TEXT NOT NULL,
                PRIMARY KEY (kind, identifier)
            );
            CREATE TABLE IF NOT EXISTS subject_token_versions (
                subject_id TEXT PRIMARY KEY,
                minimum_version INTEGER NOT NULL CHECK (minimum_version >= 0),
                updated_at INTEGER NOT NULL
            );
            """
        )
        self._connection.commit()

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def revoke(self, kind: str, identifier: str, reason: str = "revoked", *, now: int | None = None) -> None:
        if kind not in _REVOCABLE_KINDS:
            raise ValueError(f"kind must be one of {sorted(_REVOCABLE_KINDS)}")
        if not isinstance(identifier, str) or not identifier.strip():
            raise ValueError("identifier is required")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
            raise ValueError("reason must be between 1 and 500 characters")
        timestamp = int(time.time()) if now is None else now
        with self._lock, self._connection:
            self._connection.execute(
                """
                INSERT INTO revoked_entities (kind, identifier, revoked_at, reason)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(kind, identifier) DO UPDATE SET
                    revoked_at = excluded.revoked_at,
                    reason = excluded.reason
                """,
                (kind, identifier, timestamp, reason),
            )

    def revoke_subject(self, subject_id: str, reason: str = "revoked") -> None:
        self.revoke("subject_id", subject_id, reason)

    def revoke_agent(self, agent_id: str, reason: str = "revoked") -> None:
        self.revoke("agent_id", agent_id, reason)

    def revoke_session(self, session_id: str, reason: str = "revoked") -> None:
        self.revoke("session_id", session_id, reason)

    def revoke_jti(self, jti: str, reason: str = "revoked") -> None:
        self.revoke("jti", jti, reason)

    def revoke_grant(self, grant_id: str, reason: str = "revoked") -> None:
        self.revoke("grant_id", grant_id, reason)

    def bump_token_version(self, subject_id: str, minimum_version: int | None = None) -> int:
        if not isinstance(subject_id, str) or not subject_id.strip():
            raise ValueError("subject_id is required")
        if minimum_version is not None and (
            isinstance(minimum_version, bool) or not isinstance(minimum_version, int) or minimum_version < 0
        ):
            raise ValueError("minimum_version must be a non-negative integer")
        now = int(time.time())
        with self._lock, self._connection:
            row = self._connection.execute(
                "SELECT minimum_version FROM subject_token_versions WHERE subject_id = ?",
                (subject_id,),
            ).fetchone()
            current = int(row["minimum_version"]) if row else 0
            updated = current + 1 if minimum_version is None else max(current, minimum_version)
            self._connection.execute(
                """
                INSERT INTO subject_token_versions (subject_id, minimum_version, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(subject_id) DO UPDATE SET
                    minimum_version = excluded.minimum_version,
                    updated_at = excluded.updated_at
                """,
                (subject_id, updated, now),
            )
        return updated

    def is_revoked(self, subject: VerifiedSubject) -> bool:
        return self.is_identity_revoked(subject.identity, session_id=subject.session_id, jti=subject.jti)

    def is_identity_revoked(
        self,
        identity: SubjectIdentity,
        *,
        session_id: str | None = None,
        jti: str | None = None,
        grant_id: str | None = None,
    ) -> bool:
        subject_id = identity.subject_id
        agent_id = identity.agent_id
        token_version = identity.token_version
        identifiers = (
            ("subject_id", subject_id),
            ("agent_id", agent_id),
            ("session_id", session_id),
            ("jti", jti),
            ("grant_id", grant_id),
        )
        with self._lock:
            for kind, identifier in identifiers:
                if not identifier:
                    continue
                row = self._connection.execute(
                    "SELECT 1 FROM revoked_entities WHERE kind = ? AND identifier = ?",
                    (kind, identifier),
                ).fetchone()
                if row is not None:
                    return True
            row = self._connection.execute(
                "SELECT minimum_version FROM subject_token_versions WHERE subject_id = ?",
                (subject_id,),
            ).fetchone()
        return row is not None and token_version < int(row["minimum_version"])

    def verify_current(self, subject: VerifiedSubject) -> None:
        if self.is_revoked(subject):
            raise PermissionError("subject assertion has been revoked")

    def verify_identity_current(
        self,
        identity: SubjectIdentity,
        *,
        session_id: str | None = None,
        jti: str | None = None,
        grant_id: str | None = None,
    ) -> None:
        if self.is_identity_revoked(
            identity,
            session_id=session_id,
            jti=jti,
            grant_id=grant_id,
        ):
            raise PermissionError("subject identity has been revoked")
