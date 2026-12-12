from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from .policy_models import PolicyDocument


class PolicyUnavailable(PermissionError):
    pass


class SQLitePolicyRegistry:
    """Versioned trusted policy registry; stored canonical documents are integrity checked."""

    def __init__(self, database_path: str | Path) -> None:
        self.database_path = str(database_path)
        if self.database_path != ":memory:":
            Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.database_path, timeout=5, check_same_thread=False)
        self._db.execute("PRAGMA foreign_keys = ON")
        self._db.execute(
            """CREATE TABLE IF NOT EXISTS trusted_policies (
                policy_id TEXT NOT NULL, version TEXT NOT NULL, tenant_id TEXT NOT NULL,
                document TEXT NOT NULL, sha256 TEXT NOT NULL, created_at TEXT NOT NULL,
                PRIMARY KEY(policy_id, version)
            )"""
        )
        self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def put(self, policy: PolicyDocument) -> None:
        if not isinstance(policy, PolicyDocument):
            raise TypeError("policy must be a PolicyDocument")
        document = json.dumps(
            policy.model_dump(mode="json"), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        digest = hashlib.sha256(document.encode("utf-8")).hexdigest()
        with self._lock, self._db:
            row = self._db.execute(
                "SELECT document, sha256 FROM trusted_policies WHERE policy_id=? AND version=?",
                (policy.policy_id, policy.version),
            ).fetchone()
            if row is not None:
                if row[0] == document and row[1] == digest:
                    return
                raise ValueError("policy versions are immutable; publish a new version")
            self._db.execute(
                """INSERT INTO trusted_policies
                   (policy_id, version, tenant_id, document, sha256, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (policy.policy_id, policy.version, policy.tenant_id, document, digest,
                 datetime.now(timezone.utc).isoformat()),
            )

    def get(self, policy_id: str, version: str, tenant_id: str) -> PolicyDocument:
        with self._lock:
            row = self._db.execute(
                """SELECT tenant_id, document, sha256 FROM trusted_policies
                   WHERE policy_id=? AND version=?""",
                (policy_id, version),
            ).fetchone()
        if row is None or row[0] != tenant_id:
            raise PolicyUnavailable("trusted policy is missing")
        document = str(row[1])
        if not hashlib.sha256(document.encode("utf-8")).hexdigest() == row[2]:
            raise PolicyUnavailable("trusted policy integrity check failed")
        policy = PolicyDocument.model_validate_json(document)
        if not policy.is_active():
            raise PolicyUnavailable("trusted policy is not active")
        return policy
