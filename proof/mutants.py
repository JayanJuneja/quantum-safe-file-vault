"""Twenty vaults broken on purpose.

Each one contains a mistake a real developer could make. All of them still work
normally for honest users, which is why this kind of mistake gets shipped. The
question is whether the checks notice.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

from vault import app, crypto, legacy, store
from vault.crypto import VaultError
from vault.store import Session, Vault


@dataclass(frozen=True)
class Mutant:
    name: str
    mistake: str
    patches: Callable[[], list]

    @contextmanager
    def active(self) -> Iterator[None]:
        running = self.patches()
        for p in running:
            p.start()
        try:
            yield
        finally:
            for p in reversed(running):
                p.stop()


MUTANTS: list[Mutant] = []


def mutant(mistake: str):
    def add(patches: Callable[[], list]):
        MUTANTS.append(Mutant(patches.__name__, mistake, patches))
        return patches

    return add


_X_ONLY = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
_real = {name: getattr(crypto, name) for name in ("wrap_key", "unwrap_key", "seal", "unseal", "check_signature", "new_file_key")}
_write, _unlock, _login, _create = Vault._write, Vault._unlock, Vault.login, Vault.create_user


# --- the quantum-safe part -------------------------------------------------


@mutant("Creates the ML-KEM key but never uses it")
def mlkem_is_decoration():
    def wrap(key, public, file_id, epoch, reader):
        unused, _ = mlkem.MLKEM768PublicKey.from_public_bytes(public.mlkem).encapsulate()
        decoy = _real["wrap_key"](key, public, file_id, epoch, reader)[:1088]
        info = crypto._wrap_context(file_id, epoch, reader)
        return decoy + _X_ONLY.encrypt(key, x25519.X25519PublicKey.from_public_bytes(public.x25519), info=info)

    def unwrap(wrapped, me, file_id, epoch, reader):
        try:
            return _X_ONLY.decrypt(wrapped[1088:], me.x25519, info=crypto._wrap_context(file_id, epoch, reader))
        except (InvalidTag, ValueError):
            raise VaultError("damaged") from None

    return [patch.object(crypto, "wrap_key", wrap), patch.object(crypto, "unwrap_key", unwrap)]


@mutant("Keeps a second copy of each file key, locked the old way, 'for compatibility'")
def old_style_copy_kept():
    def upgrade(old, owner, password, new, session):
        private = old.login(owner, password)
        moved = _real_upgrade(old, owner, password, new, session)
        with new._db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS compat (file_id TEXT, key BLOB)")
        for new_id in moved.values():
            key = new._unlock(session, new_id)[2]
            with new._db() as db:
                db.execute("INSERT INTO compat VALUES (?,?)", (new_id, private.public_key().encrypt(key, legacy.OAEP)))
        return moved

    return [patch("proof.checks.upgrade", upgrade)]


_real_upgrade = legacy.upgrade


@mutant("Accepts files that ask for the old encryption, if their signature is fine")
def old_suites_still_accepted():
    def unlock(self, session, file_id):
        with self._db() as db:
            row = db.execute("SELECT header FROM files WHERE id=?", (file_id,)).fetchone()
        suite = json.loads(row["header"]).get("suite") if row else crypto.SUITE
        with patch.object(crypto, "SUITE", suite):
            return _unlock_any(self, session, file_id)

    def _unlock_any(self, session, file_id):
        real = crypto._wrap_context
        with patch.object(crypto, "_wrap_context", lambda *a: real(*a).replace(json.dumps(crypto.SUITE).encode(), json.dumps(REAL_SUITE).encode())):
            with patch.object(Vault, "_share_message", staticmethod(_share_message_real_suite)):
                return _unlock(self, session, file_id)

    return [patch.object(Vault, "_unlock", unlock)]


REAL_SUITE = crypto.SUITE


def _share_message_real_suite(file_id, epoch, reader, wrapped):
    return crypto.canonical(
        {"use": "share", "suite": REAL_SUITE, "file": file_id, "epoch": epoch, "to": reader, "key": crypto.digest(wrapped)}
    )


@mutant("The upgrade copies files over but never deletes the old ones")
def upgrade_leaves_old_files():
    return [patch.object(legacy.LegacyVault, "forget", lambda self, owner: None)]


@mutant("The upgrade writes readable temporary files and forgets them")
def upgrade_leaves_temp_files():
    real_upload = Vault.upload

    def upload(self, session, name, data):
        if b"OLD" in data or name.endswith(".tmp"):
            Path(self.path).with_name(f"{name}.tmp").write_bytes(data)
        return real_upload(self, session, name, data)

    return [patch.object(Vault, "upload", upload)]


# --- keys and randomness ---------------------------------------------------


@mutant("Makes the file key from the file's id instead of at random")
def key_from_file_id():
    def write(self, session, file_id, epoch, name, data, readers):
        with patch.object(crypto, "new_file_key", lambda: hashlib.sha256(file_id.encode()).digest()):
            return _write(self, session, file_id, epoch, name, data, readers)

    return [patch.object(Vault, "_write", write)]


@mutant("Uses one file key for every file")
def one_key_for_everything():
    shared = os.urandom(32)
    return [patch.object(crypto, "new_file_key", lambda: shared)]


@mutant("Uses the same nonce every time")
def nonce_never_changes():
    return [patch.object(crypto, "new_nonce", lambda: b"\0" * 12)]


@mutant("Makes 128-bit file keys")
def short_file_keys():
    return [patch.object(crypto, "new_file_key", lambda: os.urandom(16))]


@mutant("Makes file keys with only 16 random bits, padded to full length")
def predictable_file_keys():
    return [patch.object(crypto, "new_file_key", lambda: b"\x07" * 30 + os.urandom(2))]


@mutant("Stores private keys without locking them")
def private_keys_in_the_open():
    def create(self, name, password):
        _create(self, name, password)
        me = _login(self, name, password)
        with self._db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS recovery (name TEXT, identity BLOB)")
            db.execute("INSERT INTO recovery VALUES (?,?)", (name, me.identity.to_bytes()))

    return [patch.object(Vault, "create_user", create)]


@mutant("Stores file names as plain text, for faster searching")
def file_names_in_the_open():
    def write(self, session, file_id, epoch, name, data, readers):
        _write(self, session, file_id, epoch, name, data, readers)
        with self._db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS search (file_id TEXT, name TEXT)")
            db.execute("INSERT INTO search VALUES (?,?)", (file_id, name))

    return [patch.object(Vault, "_write", write)]


@mutant("Makes password guessing cheap")
def cheap_passwords():
    real_init = Vault.__init__
    return [patch.object(Vault, "__init__", lambda self, path, password_cost=2**10: real_init(self, path, password_cost))]


# --- tampering --------------------------------------------------------------


@mutant("Never checks signatures")
def signatures_ignored():
    return [patch.object(crypto, "check_signature", lambda *a: None)]


@mutant("Signs the file's details but not its contents")
def signature_skips_contents():
    def message(header, sealed_name, sealed_body):
        return crypto.canonical({"use": "file", "header": header.decode()})

    return [patch.object(Vault, "_file_message", staticmethod(message))]


@mutant("Never checks that a file is the one that was asked for")
def file_id_not_checked():
    def unlock(self, session, file_id):
        real_loads = json.loads

        class Loose(dict):
            def get(self, key, default=None):
                return file_id if key == "file" else super().get(key, default)

        with patch.object(store.json, "loads", lambda text: Loose(real_loads(text))):
            return _unlock(self, session, file_id)

    context = crypto._wrap_context
    return [
        patch.object(Vault, "_unlock", unlock),
        patch.object(crypto, "_wrap_context", lambda file_id, epoch, reader: context("any", epoch, reader)),
        patch.object(Vault, "_share_message", staticmethod(lambda f, e, r, w: crypto.canonical({"to": r, "key": crypto.digest(w)}))),
    ]


# --- who may do what --------------------------------------------------------


@mutant("Lets any reader share, remove readers and delete")
def owner_not_checked():
    return [patch.object(Vault, "_unlock_as_owner", _unlock)]


@mutant("Removing a reader only hides the file from them")
def removal_keeps_the_key():
    def revoke(self, session, file_id, reader):
        self._unlock_as_owner(session, file_id)
        with self._db() as db:
            db.execute("DELETE FROM shares WHERE file_id=? AND reader=?", (file_id, reader))

    return [patch.object(Vault, "revoke", revoke)]


@mutant("Signing out clears the browser but leaves the session open")
def sign_out_does_nothing():
    return [patch.object(app.Sessions, "end", lambda self, token: None)]


@mutant("Never slows down password guessing")
def no_lockout():
    return [patch.object(app.Sessions, "blocked", lambda self, name: False)]
