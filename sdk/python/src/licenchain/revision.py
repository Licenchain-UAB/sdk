"""Seller-local, atomic revision protection. Never persist raw licence identifiers."""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from ._http import LicenChainConfigError
from ._licence_key import parse_licence_key

_MAX_REVISION = 2**53 - 1


def check_minimum_revision(value: int | None) -> int:
    if value is None:
        return 1
    if type(value) is not int or not 1 <= value <= _MAX_REVISION:
        raise LicenChainConfigError("minimum_revision must be a positive safe integer")
    return value


def _reference(secret: bytes, parts: tuple[str, ...]) -> str:
    if not isinstance(secret, bytes) or len(secret) < 32:
        raise LicenChainConfigError("reference_secret must contain at least 32 bytes")
    if any(not isinstance(part, str) or not part for part in parts):
        raise LicenChainConfigError("reference context must use non-empty strings")
    try:
        data = json.dumps(parts, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except UnicodeError:
        raise LicenChainConfigError("reference context must contain valid Unicode") from None
    return hmac.new(secret, data, hashlib.sha256).hexdigest()


def licence_reference(licence_key: str, secret: bytes, *, environment: str = "default", tenant: str = "default") -> str:
    """A seller-keyed canonical identifier scoped to the environment and tenant. Inject a securely stored secret.

    Changing the secret creates a new namespace; retain/migrate old revision state before rotation if required.
    """
    parsed = parse_licence_key(licence_key)
    if parsed is None:
        raise LicenChainConfigError("invalid licence identity")
    return _reference(secret, (environment, tenant, parsed.key))


class RevisionStore(Protocol):
    """Atomic monotonic revision observations; a withdrawal is sticky at its observed revision.

    Return True only when the candidate revision is not older than the trusted minimum or stored state and not
    withdrawn. `observe` MUST preserve a trustworthy withdrawal even when it returns False. Implementations must
    linearize reads and updates for each scope across all callers sharing the store; exceptions fail closed.
    """
    def observe(self, scope_ref: str, revision: int, withdrawn: bool, minimum_revision: int = 1) -> bool: ...
    def check(self, scope_ref: str, revision: int, minimum_revision: int = 1) -> bool: ...


def _validate(scope_ref: str, revision: int, minimum: int, withdrawn: bool = False) -> None:
    if not isinstance(scope_ref, str) or len(scope_ref) != 64 or any(c not in "0123456789abcdef" for c in scope_ref):
        raise LicenChainConfigError("scope_ref must be a keyed reference")
    if type(revision) is not int or type(minimum) is not int or type(withdrawn) is not bool:
        raise LicenChainConfigError("invalid revision observation")
    check_minimum_revision(revision)
    check_minimum_revision(minimum)


def _next(current: tuple[int, bool] | None, revision: int, withdrawn: bool, minimum: int) -> tuple[tuple[int, bool] | None, bool]:
    if current is None or minimum > current[0]:
        current = (minimum, False)
    if revision < minimum or (current is not None and revision < current[0]):
        return current, False
    value = (revision, withdrawn or (current is not None and current[0] == revision and current[1]))
    return value, not value[1]


def _check(current: tuple[int, bool] | None, revision: int, minimum: int) -> bool:
    return revision >= minimum and (current is None or revision > current[0] or (revision == current[0] and not current[1]))


class InMemoryRevisionStore:
    """Thread-safe, process-local; use persistent storage when restart/multi-process protection is required."""
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._states: dict[str, tuple[int, bool]] = {}

    def observe(self, scope_ref: str, revision: int, withdrawn: bool, minimum_revision: int = 1) -> bool:
        _validate(scope_ref, revision, minimum_revision, withdrawn)
        with self._lock:
            value, allowed = _next(self._states.get(scope_ref), revision, withdrawn, minimum_revision)
            if value is not None:
                self._states[scope_ref] = value
            return allowed

    def check(self, scope_ref: str, revision: int, minimum_revision: int = 1) -> bool:
        _validate(scope_ref, revision, minimum_revision)
        with self._lock:
            return _check(self._states.get(scope_ref), revision, minimum_revision)


class SQLiteRevisionStore:
    """Durable, transactionally serialized revision protection in a seller-owned SQLite file.

    All workers must use the same local database and reference secret. A distributed deployment should implement
    RevisionStore on its shared durable datastore. Do not silently drop, reset or evict this state.
    """
    def __init__(self, path: str | Path, *, timeout: float = 5.0) -> None:
        self._path, self._timeout = str(path), timeout
        if not self._path or self._path == ":memory:":
            raise LicenChainConfigError("SQLiteRevisionStore requires a persistent file path")
        db = self._connect()
        try:
            db.execute("CREATE TABLE IF NOT EXISTS lc_verify_revisions (scope TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991), withdrawn INTEGER NOT NULL CHECK(withdrawn IN (0, 1)))")
        finally:
            db.close()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path, timeout=self._timeout, isolation_level=None)

    @staticmethod
    def _read(db: sqlite3.Connection, scope: str) -> tuple[int, bool] | None:
        row = db.execute("SELECT revision, withdrawn FROM lc_verify_revisions WHERE scope=?", (scope,)).fetchone()
        if row is None:
            return None
        if type(row[0]) is not int or not 1 <= row[0] <= _MAX_REVISION or type(row[1]) is not int or row[1] not in (0, 1):
            raise ValueError("corrupt revision state")
        return (row[0], bool(row[1]))

    def observe(self, scope_ref: str, revision: int, withdrawn: bool, minimum_revision: int = 1) -> bool:
        _validate(scope_ref, revision, minimum_revision, withdrawn)
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            previous = self._read(db, scope_ref)
            value, allowed = _next(previous, revision, withdrawn, minimum_revision)
            if value is not None and value != previous:
                db.execute("INSERT INTO lc_verify_revisions VALUES (?, ?, ?) ON CONFLICT(scope) DO UPDATE SET revision=excluded.revision, withdrawn=excluded.withdrawn",
                           (scope_ref, value[0], int(value[1])))
            db.commit()
            return allowed
        finally:
            db.close()  # uncommitted changes roll back on every exception

    def check(self, scope_ref: str, revision: int, minimum_revision: int = 1) -> bool:
        _validate(scope_ref, revision, minimum_revision)
        db = self._connect()
        try:
            return _check(self._read(db, scope_ref), revision, minimum_revision)
        finally:
            db.close()


@dataclass(frozen=True)
class RevisionProtection:
    environment: str
    reference_secret: bytes = field(repr=False)
    store: RevisionStore = field(repr=False)

    def __post_init__(self) -> None:
        _reference(self.reference_secret, (self.environment,))
        if not callable(getattr(self.store, "observe", None)) or not callable(getattr(self.store, "check", None)):
            raise LicenChainConfigError("revision protection requires a RevisionStore")

    def scope(self, licence_key: str, tenant: str) -> str:
        return licence_reference(licence_key, self.reference_secret, environment=self.environment, tenant=tenant)

    def observe(self, licence_key: str, tenant: str, revision: int, withdrawn: bool, minimum_revision: int = 1) -> bool:
        return self.store.observe(self.scope(licence_key, tenant), revision, withdrawn, minimum_revision) is True

    def check(self, licence_key: str, tenant: str, revision: int, minimum_revision: int = 1) -> bool:
        return self.store.check(self.scope(licence_key, tenant), revision, minimum_revision) is True
