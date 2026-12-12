from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path
from typing import Protocol


class AuthorizationReplay(PermissionError):
    pass


class OneUseStore(Protocol):
    def consume(self, namespace: str, jti: str, expires_at: int) -> bool: ...
    def consume_many(self, entries: tuple[tuple[str, str, int], ...]) -> bool: ...


class InMemoryOneUseStore:
    """Test-only atomic store; do not use across production processes."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._used: set[tuple[str, str]] = set()

    def consume(self, namespace: str, jti: str, expires_at: int) -> bool:
        return self.consume_many(((namespace, jti, expires_at),))

    def consume_many(self, entries: tuple[tuple[str, str, int], ...]) -> bool:
        now = int(time.time())
        if not entries or any(not namespace or not jti or expires_at <= now for namespace, jti, expires_at in entries):
            return False
        if len({(namespace, jti) for namespace, jti, _ in entries}) != len(entries):
            return False
        with self._lock:
            if any((namespace, jti) in self._used for namespace, jti, _ in entries):
                return False
            self._used.update((namespace, jti) for namespace, jti, _ in entries)
            return True


class SQLiteOneUseStore:
    """Transactional durable one-use store shared by workers using one SQLite database."""

    def __init__(self, database_path: str | Path) -> None:
        self.database_path = str(database_path)
        if self.database_path != ":memory:":
            Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.database_path, timeout=5, check_same_thread=False)
        self._db.execute("PRAGMA journal_mode = WAL")
        self._db.execute(
            """CREATE TABLE IF NOT EXISTS consumed_authorizations (
                namespace TEXT NOT NULL, jti TEXT NOT NULL, expires_at INTEGER NOT NULL,
                consumed_at INTEGER NOT NULL, PRIMARY KEY(namespace, jti)
            )"""
        )
        self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def consume(self, namespace: str, jti: str, expires_at: int) -> bool:
        return self.consume_many(((namespace, jti, expires_at),))

    def consume_many(self, entries: tuple[tuple[str, str, int], ...]) -> bool:
        now = int(time.time())
        if not entries or any(not namespace or not jti or expires_at <= now for namespace, jti, expires_at in entries):
            return False
        if len({(namespace, jti) for namespace, jti, _ in entries}) != len(entries):
            return False
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute("DELETE FROM consumed_authorizations WHERE expires_at <= ?", (now,))
                self._db.executemany(
                    "INSERT INTO consumed_authorizations(namespace,jti,expires_at,consumed_at) VALUES(?,?,?,?)",
                    [(namespace, jti, expires_at, now) for namespace, jti, expires_at in entries],
                )
                self._db.commit()
                return True
            except sqlite3.IntegrityError:
                self._db.rollback()
                return False
            except Exception:
                self._db.rollback()
                raise


def require_consumed(store: OneUseStore, namespace: str, jti: str, expires_at: int) -> None:
    if not store.consume(namespace, jti, expires_at):
        raise AuthorizationReplay("authorization token is expired or already consumed")
