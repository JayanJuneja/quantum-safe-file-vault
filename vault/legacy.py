"""An old-style vault, the way many systems still work: RSA-2048 and AES.

It exists for two reasons: to be attacked, and to be upgraded from. The vault
in store.py never imports it.
"""

from __future__ import annotations

import os
import secrets
import sqlite3
from contextlib import closing

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from . import crypto
from .crypto import VaultError
from .store import Session, Vault

OAEP = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
PSS = padding.PSS(padding.MGF1(hashes.SHA256()), 32)


class LegacyVault:
    def __init__(self, path: str, password_cost: int = 2**17):
        self.path = path
        self.password_cost = password_cost
        with closing(self._db()) as db, db:
            db.executescript(
                "CREATE TABLE IF NOT EXISTS users (name TEXT PRIMARY KEY, salt BLOB, sealed_key BLOB, public_key BLOB);"
                "CREATE TABLE IF NOT EXISTS files (id TEXT PRIMARY KEY, owner TEXT, name TEXT, wrapped_key BLOB, sealed_body BLOB, signature BLOB);"
            )

    def _db(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA secure_delete = ON")
        return db

    def create_user(self, name: str, password: str) -> None:
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        salt = os.urandom(16)
        raw = private.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        sealed = crypto.seal(crypto.key_from_password(password, salt, self.password_cost), raw, name.encode())
        public = private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        with closing(self._db()) as db, db:
            db.execute("INSERT INTO users VALUES (?,?,?,?)", (name, salt, sealed, public))

    def login(self, name: str, password: str) -> rsa.RSAPrivateKey:
        with closing(self._db()) as db:
            row = db.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()
        if row is None:
            raise VaultError("Wrong name or password.")
        key = crypto.key_from_password(password, row["salt"], self.password_cost)
        return serialization.load_der_private_key(crypto.unseal(key, row["sealed_key"], name.encode()), None)

    def upload(self, private: rsa.RSAPrivateKey, owner: str, name: str, data: bytes) -> str:
        file_id = secrets.token_hex(16)
        file_key = os.urandom(32)
        wrapped = private.public_key().encrypt(file_key, OAEP)
        sealed = crypto.seal(file_key, data, file_id.encode())
        signature = private.sign(wrapped + sealed, PSS, hashes.SHA256())
        with closing(self._db()) as db, db:
            db.execute("INSERT INTO files VALUES (?,?,?,?,?,?)", (file_id, owner, name, wrapped, sealed, signature))
        return file_id

    def rows(self, owner: str) -> list[sqlite3.Row]:
        with closing(self._db()) as db:
            return db.execute("SELECT * FROM files WHERE owner=?", (owner,)).fetchall()

    @staticmethod
    def open_row(private: rsa.RSAPrivateKey, row) -> bytes:
        try:
            private.public_key().verify(row["signature"], row["wrapped_key"] + row["sealed_body"], PSS, hashes.SHA256())
            file_key = private.decrypt(row["wrapped_key"], OAEP)
        except (InvalidSignature, ValueError):
            raise VaultError("This file was changed.") from None
        return crypto.unseal(file_key, row["sealed_body"], row["id"].encode())

    def forget(self, owner: str) -> None:
        with closing(self._db()) as db, db:
            db.execute("DELETE FROM files WHERE owner=?", (owner,))
            db.execute("DELETE FROM users WHERE name=?", (owner,))


def upgrade(old: LegacyVault, owner: str, old_password: str, new: Vault, session: Session) -> dict[str, str]:
    """Move one person's files to the new vault. Returns old id -> new id.

    Every file is read back from the new vault before anything old is deleted.
    This can't help with copies someone already took of the old files.
    """
    private = old.login(owner, old_password)
    moved = {}
    for row in old.rows(owner):
        data = old.open_row(private, row)
        new_id = new.upload(session, row["name"], data)
        if new.open(session, new_id) != (row["name"], data):
            raise VaultError("A file didn't survive the move, so nothing old was deleted.")
        moved[row["id"]] = new_id
    old.forget(owner)
    return moved
