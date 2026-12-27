"""The vault itself: accounts, files and sharing, kept in one SQLite file.

The database is assumed to be stolen. Nothing in it opens a file without a
password, and any change to a stored file is caught when someone opens it.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass

from . import crypto
from .crypto import Identity, PublicIdentity, VaultError

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    name TEXT PRIMARY KEY, salt BLOB NOT NULL, cost INTEGER NOT NULL,
    sealed_identity BLOB NOT NULL, public_identity TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS files (
    id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES users(name),
    header TEXT NOT NULL, sealed_name BLOB NOT NULL, sealed_body BLOB NOT NULL,
    signature BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS shares (
    file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    reader TEXT NOT NULL REFERENCES users(name),
    wrapped_key BLOB NOT NULL, signature BLOB NOT NULL,
    PRIMARY KEY (file_id, reader));
"""

NAME_RULE = re.compile(r"[a-z0-9_-]{2,32}")
MIN_PASSWORD = 12
NO_FILE = "No such file."  # the same words whether it is missing or not yours


@dataclass(frozen=True)
class Session:
    user: str
    identity: Identity


class Vault:
    def __init__(self, path: str, password_cost: int = 2**17):
        self.path = path
        self.password_cost = password_cost
        with self._db() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def _db(self):
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA secure_delete = ON")
        try:
            with db:
                yield db
        finally:
            db.close()

    # --- accounts ---------------------------------------------------------

    def create_user(self, name: str, password: str) -> None:
        if not NAME_RULE.fullmatch(name):
            raise VaultError("Use 2 to 32 lowercase letters, digits, - or _ for the name.")
        if len(password) < MIN_PASSWORD:
            raise VaultError(f"Use at least {MIN_PASSWORD} characters for the password.")
        identity = Identity.generate()
        salt = os.urandom(16)
        key = crypto.key_from_password(password, salt, self.password_cost)
        sealed = crypto.seal(key, identity.to_bytes(), self._identity_context(name))
        try:
            with self._db() as db:
                db.execute(
                    "INSERT INTO users VALUES (?,?,?,?,?)",
                    (name, salt, self.password_cost, sealed, identity.public().to_json()),
                )
        except sqlite3.IntegrityError:
            raise VaultError("That name is taken.") from None

    def login(self, name: str, password: str) -> Session:
        with self._db() as db:
            row = db.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()
        if row is None:
            # Do the slow work anyway, so timing doesn't reveal who has an account.
            crypto.key_from_password(password, b"\0" * 16, self.password_cost)
            raise VaultError("Wrong name or password.")
        key = crypto.key_from_password(password, row["salt"], row["cost"])
        try:
            opened = crypto.unseal(key, row["sealed_identity"], self._identity_context(name))
        except VaultError:
            raise VaultError("Wrong name or password.") from None
        return Session(name, Identity.from_bytes(opened))

    @staticmethod
    def _identity_context(name: str) -> bytes:
        return crypto.canonical({"suite": crypto.SUITE, "use": "identity", "user": name})

    def public_identity(self, name: str) -> PublicIdentity:
        with self._db() as db:
            row = db.execute("SELECT public_identity FROM users WHERE name=?", (name,)).fetchone()
        if row is None:
            raise VaultError("No such user.")
        return PublicIdentity.from_json(row["public_identity"])

    # --- files ------------------------------------------------------------

    def upload(self, session: Session, name: str, data: bytes) -> str:
        file_id = secrets.token_hex(16)
        self._write(session, file_id, 1, name, data, [session.user])
        return file_id

    def _write(self, session: Session, file_id: str, epoch: int, name: str, data: bytes, readers: list[str]) -> None:
        """Lock a file with a new key and save it for exactly these readers."""
        file_key = crypto.new_file_key()
        header = crypto.canonical(
            {"suite": crypto.SUITE, "file": file_id, "owner": session.user, "epoch": epoch}
        )
        sealed_name = crypto.seal(file_key, name.encode(), header + b"|name")
        sealed_body = crypto.seal(file_key, data, header + b"|body")
        signature = crypto.sign(session.identity, self._file_message(header, sealed_name, sealed_body))
        with self._db() as db:
            db.execute("DELETE FROM shares WHERE file_id=?", (file_id,))
            db.execute(
                "INSERT INTO files VALUES (?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
                "header=excluded.header, sealed_name=excluded.sealed_name, "
                "sealed_body=excluded.sealed_body, signature=excluded.signature",
                (file_id, session.user, header.decode(), sealed_name, sealed_body, signature),
            )
            for reader in readers:
                self._add_reader(db, session, file_id, epoch, file_key, reader)

    def _add_reader(self, db, session: Session, file_id: str, epoch: int, file_key: bytes, reader: str) -> None:
        public = session.identity.public() if reader == session.user else self.public_identity(reader)
        wrapped = crypto.wrap_key(file_key, public, file_id, epoch, reader)
        signature = crypto.sign(session.identity, self._share_message(file_id, epoch, reader, wrapped))
        db.execute("INSERT OR REPLACE INTO shares VALUES (?,?,?,?)", (file_id, reader, wrapped, signature))

    @staticmethod
    def _file_message(header: bytes, sealed_name: bytes, sealed_body: bytes) -> bytes:
        return crypto.canonical(
            {"use": "file", "header": header.decode(), "name": crypto.digest(sealed_name), "body": crypto.digest(sealed_body)}
        )

    @staticmethod
    def _share_message(file_id: str, epoch: int, reader: str, wrapped: bytes) -> bytes:
        return crypto.canonical(
            {"use": "share", "suite": crypto.SUITE, "file": file_id, "epoch": epoch, "to": reader, "key": crypto.digest(wrapped)}
        )

    def _unlock(self, session: Session, file_id: str) -> tuple[sqlite3.Row, dict, bytes]:
        """Check everything about a file, then return it with its key."""
        with self._db() as db:
            row = db.execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()
            share = db.execute(
                "SELECT * FROM shares WHERE file_id=? AND reader=?", (file_id, session.user)
            ).fetchone()
        if row is None or share is None:
            raise VaultError(NO_FILE)
        header = json.loads(row["header"])
        if header.get("suite") != crypto.SUITE:
            # There is no "try the old way" branch. That is what stops downgrades.
            raise VaultError("This file doesn't use the vault's encryption, so it was refused.")
        if header.get("file") != file_id or header.get("owner") != row["owner"]:
            raise VaultError("This file's details were changed.")
        owner = (
            session.identity.public() if row["owner"] == session.user else self.public_identity(row["owner"])
        )
        crypto.check_signature(
            owner, row["signature"], self._file_message(row["header"].encode(), row["sealed_name"], row["sealed_body"])
        )
        crypto.check_signature(
            owner, share["signature"], self._share_message(file_id, header["epoch"], session.user, share["wrapped_key"])
        )
        key = crypto.unwrap_key(share["wrapped_key"], session.identity, file_id, header["epoch"], session.user)
        return row, header, key

    def open(self, session: Session, file_id: str) -> tuple[str, bytes]:
        row, _, key = self._unlock(session, file_id)
        bound = row["header"].encode()
        name = crypto.unseal(key, row["sealed_name"], bound + b"|name").decode()
        return name, crypto.unseal(key, row["sealed_body"], bound + b"|body")

    def list_files(self, session: Session) -> list[dict]:
        with self._db() as db:
            ids = [r["file_id"] for r in db.execute("SELECT file_id FROM shares WHERE reader=?", (session.user,))]
        listed = []
        for file_id in ids:
            try:
                row, header, key = self._unlock(session, file_id)
                name = crypto.unseal(key, row["sealed_name"], row["header"].encode() + b"|name").decode()
                listed.append(
                    {"id": file_id, "name": name, "owner": row["owner"], "readers": self._readers(file_id), "ok": True}
                )
            except VaultError as error:
                listed.append({"id": file_id, "name": "(refused)", "owner": "", "readers": [], "ok": False, "why": str(error)})
        return sorted(listed, key=lambda f: f["name"])

    def _readers(self, file_id: str) -> list[str]:
        with self._db() as db:
            return [r["reader"] for r in db.execute("SELECT reader FROM shares WHERE file_id=? ORDER BY reader", (file_id,))]

    def _unlock_as_owner(self, session: Session, file_id: str) -> tuple[sqlite3.Row, dict, bytes]:
        row, header, key = self._unlock(session, file_id)
        if row["owner"] != session.user:
            raise VaultError("Only the owner can do that.")
        return row, header, key

    # --- sharing ----------------------------------------------------------

    def share(self, session: Session, file_id: str, reader: str) -> None:
        _, header, key = self._unlock_as_owner(session, file_id)
        self.public_identity(reader)
        with self._db() as db:
            self._add_reader(db, session, file_id, header["epoch"], key, reader)

    def revoke(self, session: Session, file_id: str, reader: str) -> None:
        """Take access away by locking the file again with a new key."""
        if reader == session.user:
            raise VaultError("You can't remove yourself. Delete the file instead.")
        _, header, _ = self._unlock_as_owner(session, file_id)
        name, data = self.open(session, file_id)
        keep = [r for r in self._readers(file_id) if r != reader]
        self._write(session, file_id, header["epoch"] + 1, name, data, keep)

    def delete(self, session: Session, file_id: str) -> None:
        self._unlock_as_owner(session, file_id)
        with self._db() as db:
            db.execute("DELETE FROM files WHERE id=?", (file_id,))
