from __future__ import annotations

import inspect
import sqlite3
import threading
from collections.abc import Awaitable, Callable, Mapping
from copy import deepcopy
from pathlib import Path
from typing import Any, Protocol

from .identity import SubjectIdentity


class CompensableAction(Protocol):
    tool_name: str
    action_id: str
    idempotency_key: str | None
    subject_identity: SubjectIdentity | None
    fingerprint: str


CompensationHandler = Callable[[CompensableAction, Mapping[str, Any]], Any | Awaitable[Any]]


class DuplicateIdempotencyKey(ValueError):
    pass


class CompensationRegistry:
    """Registers rollback handlers and durably reserves non-idempotent action keys."""

    def __init__(self, database_path: str | Path = ":memory:") -> None:
        self.database_path = str(database_path)
        if self.database_path != ":memory:":
            Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._handlers: dict[str, CompensationHandler] = {}
        self._connection = sqlite3.connect(self.database_path, timeout=5.0, check_same_thread=False)
        if self.database_path != ":memory:":
            self._connection.execute("PRAGMA journal_mode = WAL")
        self._connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS idempotency_keys (
                subject_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                action_fingerprint TEXT NOT NULL,
                action_id TEXT NOT NULL,
                status TEXT NOT NULL,
                PRIMARY KEY (subject_id, tool_name, idempotency_key)
            );
            CREATE TABLE IF NOT EXISTS compensation_runs (
                action_id TEXT PRIMARY KEY,
                status TEXT NOT NULL
            );
            """
        )
        self._connection.commit()

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def register(self, tool_name: str, handler: CompensationHandler) -> None:
        if not isinstance(tool_name, str) or not tool_name:
            raise ValueError("tool_name is required")
        if not callable(handler):
            raise TypeError("compensation handler must be callable")
        with self._lock:
            if tool_name in self._handlers:
                raise ValueError(f"a compensation handler is already registered for {tool_name}")
            self._handlers[tool_name] = handler

    def has_handler(self, tool_name: str) -> bool:
        with self._lock:
            return tool_name in self._handlers

    def reserve(self, action: CompensableAction) -> bool:
        subject = action.subject_identity
        subject_id = subject.subject_id if subject is not None else None
        key = action.idempotency_key
        if not subject_id or not key:
            raise ValueError("a subject identity and idempotency_key are required")
        fingerprint = action.fingerprint
        with self._lock, self._connection:
            try:
                self._connection.execute(
                    """
                    INSERT INTO idempotency_keys (
                        subject_id, tool_name, idempotency_key, action_fingerprint, action_id, status
                    ) VALUES (?, ?, ?, ?, ?, 'reserved')
                    """,
                    (subject_id, action.tool_name, key, fingerprint, action.action_id),
                )
            except sqlite3.IntegrityError as exc:
                raise DuplicateIdempotencyKey("idempotency_key has already been used") from exc
        return True

    def mark_completed(self, action: CompensableAction) -> None:
        if action.subject_identity is None or action.idempotency_key is None:
            raise ValueError("subject identity and idempotency_key are required")
        with self._lock, self._connection:
            self._connection.execute(
                """
                UPDATE idempotency_keys SET status = 'completed'
                WHERE subject_id = ? AND tool_name = ? AND idempotency_key = ? AND action_id = ?
                """,
                (action.subject_identity.subject_id, action.tool_name, action.idempotency_key, action.action_id),
            )

    async def compensate(self, action: CompensableAction, before_state: Mapping[str, Any]) -> bool:
        with self._lock:
            handler = self._handlers.get(action.tool_name)
            if handler is None:
                return False
            try:
                self._connection.execute(
                    "INSERT INTO compensation_runs (action_id, status) VALUES (?, 'running')",
                    (action.action_id,),
                )
                self._connection.commit()
            except sqlite3.IntegrityError:
                return False
        try:
            result = handler(action, deepcopy(dict(before_state)))
            if inspect.isawaitable(result):
                await result
            with self._lock, self._connection:
                self._connection.execute(
                    "UPDATE compensation_runs SET status = 'completed' WHERE action_id = ?",
                    (action.action_id,),
                )
            return True
        except Exception:
            with self._lock, self._connection:
                self._connection.execute(
                    "UPDATE compensation_runs SET status = 'failed' WHERE action_id = ?",
                    (action.action_id,),
                )
            raise
