"""What the vault promises, written as checks that try to break each promise.

Each check gets a fresh set of vaults. It raises Broken if a promise fails.
These run against the real vault, and against copies broken on purpose
(mutants.py), to see whether the checks would notice a mistake.
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from vault import crypto
from vault.crypto import VaultError
from vault.legacy import LegacyVault, upgrade
from vault.store import Vault

from .attacker import attack_new_vault, attack_old_vault

COST = 2**10  # quick passwords for tests only
PASSWORD = "correct horse battery"


class Broken(Exception):
    """A promise the vault makes turned out to be false."""


def must(condition: bool, message: str) -> None:
    if not condition:
        raise Broken(message)


def must_refuse(action: Callable[[], object], message: str) -> None:
    try:
        action()
    except VaultError:
        return
    raise Broken(message)


class World:
    """A vault with three people. Ann owns the files, Bob gets some, Eve gets none."""

    def __init__(self, folder: str):
        self.folder = Path(folder)
        self.vault = Vault(str(self.folder / "new.db"), COST)
        for name in ("ann", "bob", "eve"):
            self.vault.create_user(name, f"{PASSWORD} {name}")
        self.ann, self.bob, self.eve = (self.login(n) for n in ("ann", "bob", "eve"))

    def login(self, name: str):
        return self.vault.login(name, f"{PASSWORD} {name}")

    def sql(self, statement: str, *values: object) -> list[tuple]:
        with closing(sqlite3.connect(self.vault.path)) as db, db:
            return db.execute(statement, values).fetchall()

    def files_on_disk(self) -> bytes:
        return b"".join(p.read_bytes() for p in self.folder.rglob("*") if p.is_file())


def files_come_back(w: World) -> None:
    for data in (b"", b"x", b"hello" * 1000, bytes(range(256)) * 4096):
        file_id = w.vault.upload(w.ann, "a name.txt", data)
        must(w.vault.open(w.ann, file_id) == ("a name.txt", data), "a file changed on the way through")
    w.vault.share(w.ann, file_id, "bob")
    must(w.vault.open(w.bob, file_id)[1] == data, "a shared file didn't open for its reader")


def quantum_attacker_gets_nothing(w: World) -> None:
    ids = [w.vault.upload(w.ann, f"{i}.txt", b"secret %d" % i) for i in range(5)]
    for file_id in ids:
        w.vault.share(w.ann, file_id, "bob")
    for person in (w.ann, w.bob):
        me = person.identity
        control = attack_new_vault(w.vault.path, person.user, me.x25519, me.mlkem)
        must(len(control) == 5, "the attack code can't open files even with every key, so it proves nothing")
        must(not attack_new_vault(w.vault.path, person.user, x25519_key=me.x25519), "old-style keys alone opened files")
        must(not attack_new_vault(w.vault.path, person.user, mlkem_key=me.mlkem), "the ML-KEM key alone opened files")
        must(not attack_new_vault(w.vault.path, person.user), "files opened without any key")


def changes_are_noticed(w: World) -> None:
    file_id = w.vault.upload(w.ann, "plan.txt", b"pay 100 dollars")
    columns = [("files", "id", c) for c in ("sealed_name", "sealed_body", "signature")]
    columns += [("shares", "file_id", c) for c in ("wrapped_key", "signature")]
    for table, key, column in columns:
        good = w.sql(f"SELECT {column} FROM {table} WHERE {key}=?", file_id)[0][0]
        step = max(1, len(good) // 16)
        flipped = [good[:i] + bytes([good[i] ^ 1]) + good[i + 1 :] for i in range(0, len(good), step)]
        for bad in [*flipped, good[:-1], good[: len(good) // 2], b"", good + b"\0"]:
            w.sql(f"UPDATE {table} SET {column}=? WHERE {key}=?", bad, file_id)
            must_refuse(lambda: w.vault.open(w.ann, file_id), f"a changed {column} was accepted")
        w.sql(f"UPDATE {table} SET {column}=? WHERE {key}=?", good, file_id)
    must(w.vault.open(w.ann, file_id)[1] == b"pay 100 dollars", "the untouched file no longer opens")


def reader_cannot_rewrite_a_file(w: World) -> None:
    """Bob has the file key, so only the signature stops him editing Ann's file."""
    file_id = w.vault.upload(w.ann, "plan.txt", b"pay 100 dollars")
    w.vault.share(w.ann, file_id, "bob")
    row, _, key = w.vault._unlock(w.bob, file_id)
    forged = crypto.seal(key, b"pay 999 dollars", row["header"].encode() + b"|body")
    w.sql("UPDATE files SET sealed_body=? WHERE id=?", forged, file_id)
    must_refuse(lambda: w.vault.open(w.ann, file_id), "a reader rewrote the owner's file")


def files_cannot_be_swapped(w: World) -> None:
    a = w.vault.upload(w.ann, "a.txt", b"contents of a")
    b = w.vault.upload(w.ann, "b.txt", b"contents of b")
    row_a = w.sql("SELECT header, sealed_name, sealed_body, signature FROM files WHERE id=?", a)[0]
    row_b = w.sql("SELECT header, sealed_name, sealed_body, signature FROM files WHERE id=?", b)[0]
    share_a = w.sql("SELECT wrapped_key, signature FROM shares WHERE file_id=?", a)[0]
    change = "UPDATE files SET header=?, sealed_name=?, sealed_body=?, signature=? WHERE id=?"
    w.sql(change, *row_a, b)
    must_refuse(lambda: w.vault.open(w.ann, b), "one file was passed off as another")
    w.sql("UPDATE shares SET wrapped_key=?, signature=? WHERE file_id=?", *share_a, b)
    must_refuse(lambda: w.vault.open(w.ann, b), "one file and its key were passed off as another")
    w.sql(change, row_b[0], row_b[1], row_a[2], row_b[3], b)
    must_refuse(lambda: w.vault.open(w.ann, b), "one file's contents were put in another")


def strangers_are_kept_out(w: World) -> None:
    file_id = w.vault.upload(w.ann, "private.txt", b"for ann")
    w.vault.share(w.ann, file_id, "bob")
    must_refuse(lambda: w.vault.open(w.eve, file_id), "a stranger opened the file")
    must(w.vault.list_files(w.eve) == [], "a stranger saw the file in their list")
    for who in (w.eve, w.bob):
        must_refuse(lambda: w.vault.share(who, file_id, "eve"), f"{who.user} shared a file they don't own")
        must_refuse(lambda: w.vault.revoke(who, file_id, "bob"), f"{who.user} removed a reader")
        must_refuse(lambda: w.vault.delete(who, file_id), f"{who.user} deleted a file they don't own")
    wrapped = w.sql("SELECT wrapped_key, signature FROM shares WHERE file_id=? AND reader='bob'", file_id)[0]
    w.sql("INSERT INTO shares VALUES (?,?,?,?)", file_id, "eve", *wrapped)
    must_refuse(lambda: w.vault.open(w.eve, file_id), "a stranger used a copied key")


def removed_readers_are_locked_out(w: World) -> None:
    file_id = w.vault.upload(w.ann, "plan.txt", b"version for both")
    w.vault.share(w.ann, file_id, "bob")
    saved_key = w.vault._unlock(w.bob, file_id)[2]
    w.vault.revoke(w.ann, file_id, "bob")
    must_refuse(lambda: w.vault.open(w.bob, file_id), "a removed reader still opened the file")
    must(w.vault.open(w.ann, file_id)[1] == b"version for both", "removing a reader damaged the file")
    must(not attack_new_vault(w.vault.path, "ann", known_file_keys=(saved_key,)), "a removed reader's saved key still works")


def cannot_be_forced_back(w: World) -> None:
    file_id = w.vault.upload(w.ann, "plan.txt", b"new style")
    good = w.sql("SELECT header FROM files WHERE id=?", file_id)[0][0]
    for suite in ("RSA2048-AES256GCM", "", None, "QSFV1"):
        header = json.loads(good) | {"suite": suite}
        w.sql("UPDATE files SET header=? WHERE id=?", crypto.canonical(header).decode(), file_id)
        must_refuse(lambda: w.vault.open(w.ann, file_id), "a file claiming older encryption was accepted")
    # Even correctly signed by the owner, anything but the current suite is refused.
    body = w.sql("SELECT sealed_name, sealed_body FROM files WHERE id=?", file_id)[0]
    message = w.vault._file_message(crypto.canonical(header), *body)
    w.sql("UPDATE files SET signature=? WHERE id=?", crypto.sign(w.ann.identity, message), file_id)
    must_refuse(lambda: w.vault.open(w.ann, file_id), "older encryption was accepted because it was signed")
    # A complete, properly signed file that only differs in its suite. Added after the
    # first round: above, the lock itself failed, which hid a missing suite check.
    with patch.object(crypto, "SUITE", "RSA2048-AES256GCM"):
        whole = w.vault.upload(w.ann, "old.txt", b"old style")
        old_context = crypto._wrap_context(whole, 1, "ann")
    must(old_context != crypto._wrap_context(whole, 1, "ann"), "the key's lock doesn't name the encryption used")
    _relock_share(w, whole)
    must_refuse(lambda: w.vault.open(w.ann, whole), "a complete old-suite file was accepted")


def _relock_share(w: World, file_id: str) -> None:
    """Give an old-suite file a current key entry, so only the suite check can refuse it."""
    with patch.object(crypto, "SUITE", "RSA2048-AES256GCM"):
        wrapped = w.sql("SELECT wrapped_key FROM shares WHERE file_id=?", file_id)[0][0]
        key = crypto.unwrap_key(wrapped, w.ann.identity, file_id, 1, "ann")
    with w.vault._db() as db:
        w.vault._add_reader(db, w.ann, file_id, 1, key, "ann")


def upgrade_is_complete(w: World) -> None:
    old = LegacyVault(str(w.folder / "old.db"), COST)
    old.create_user("ann", "old password")
    rsa_key = old.login("ann", "old password")
    want = {old.upload(rsa_key, "ann", f"{i}.txt", b"OLD-SECRET-%d" % i): (f"{i}.txt", b"OLD-SECRET-%d" % i) for i in range(5)}
    must(len(attack_old_vault(old, "ann", rsa_key)) == 5, "the attack on the old vault doesn't work")
    moved = upgrade(old, "ann", "old password", w.vault, w.ann)
    must({k: w.vault.open(w.ann, v) for k, v in moved.items()} == want, "a file was lost or changed in the move")
    must(not old.rows("ann"), "old copies were left behind")
    stolen = attack_new_vault(w.vault.path, "ann", w.ann.identity.x25519, old_rsa_key=rsa_key)
    must(not stolen, "old-style keys still open upgraded files")
    must(b"OLD-SECRET" not in w.files_on_disk(), "the move left readable text on the disk")


def stolen_disk_shows_nothing(w: World) -> None:
    w.vault.upload(w.ann, "SECRET-NAME.txt", b"SECRET-CONTENTS")
    disk = w.files_on_disk()
    must(b"SECRET-CONTENTS" not in disk, "file contents are readable on the disk")
    must(b"SECRET-NAME" not in disk, "file names are readable on the disk")
    raw = json.loads(w.ann.identity.to_bytes())
    for name, value in raw.items():
        must(value.encode() not in disk and crypto.unb64(value) not in disk, f"the private {name} key is readable on the disk")


def passwords_matter(w: World) -> None:
    for wrong in ("", PASSWORD, f"{PASSWORD} ann ", f"{PASSWORD} bob"):
        must_refuse(lambda: w.vault.login("ann", wrong), "a wrong password was accepted")
    must_refuse(lambda: w.vault.login("nobody", PASSWORD), "a missing account signed in")
    must_refuse(lambda: w.vault.create_user("weak", "short"), "a short password was accepted")
    must(Vault(str(w.folder / "x.db")).password_cost >= 2**17, "password guessing is too cheap")


def keys_are_fresh(w: World) -> None:
    ids = [w.vault.upload(w.ann, "same.txt", b"same contents") for _ in range(20)]
    keys = [w.vault._unlock(w.ann, i)[2] for i in ids]
    must(len(set(keys)) == 20, "a file key was used twice")
    must(all(len(k) == 32 for k in keys), "a file key is shorter than 256 bits")
    # Added after the first round. Over 64 keys, every one of the 256 bits should be
    # both 0 and 1 at some point. This catches fixed bits, not every weak generator.
    many = [int.from_bytes(crypto.new_file_key(), "big") for _ in range(64)]
    ever_one = ever_zero = 0
    for key in many:
        ever_one |= key
        ever_zero |= ~key & (2**256 - 1)
    must(ever_one & ever_zero == 2**256 - 1, "some bits of the file key never change")
    sealed = w.sql("SELECT sealed_name, sealed_body FROM files")
    nonces = [blob[:12] for row in sealed for blob in row]
    must(len(set(nonces)) == len(nonces), "a nonce was used twice")


def web_app_keeps_people_apart(w: World) -> None:
    from fastapi.testclient import TestClient

    from vault.app import create_app

    app = create_app(w.vault)

    def person(name: str) -> TestClient:
        client = TestClient(app, headers={"X-Vault": "1"})
        reply = client.post("/api/login", json={"name": name, "password": f"{PASSWORD} {name}"})
        must(reply.status_code == 200, "a correct password was refused")
        return client

    ann, eve = person("ann"), person("eve")
    file_id = ann.post("/api/files", files={"file": ("a.txt", b"for ann")}).json()["id"]
    must(ann.get(f"/api/files/{file_id}").content == b"for ann", "the web app changed a file")
    must(eve.get(f"/api/files/{file_id}").status_code == 404, "a stranger downloaded a file")
    must(eve.delete(f"/api/files/{file_id}").status_code == 404, "a stranger deleted a file")
    must(TestClient(app).get("/api/files").status_code == 401, "files were listed without signing in")
    forged = ann.post("/api/logout", headers={"X-Vault": ""})
    must(forged.status_code == 403, "another website could act as a signed-in person")
    token = ann.cookies["vault_session"]
    must(len(token) >= 40, "session tokens are short enough to guess")
    ann.post("/api/logout")
    replay = TestClient(app, cookies={"vault_session": token}).get("/api/files")
    must(replay.status_code == 401, "a session still worked after signing out")
    for _ in range(5):
        eve.post("/api/login", json={"name": "bob", "password": "wrong password!"})
    locked = eve.post("/api/login", json={"name": "bob", "password": "wrong password!"})
    must(locked.status_code == 429, "passwords can be guessed without a pause")


CHECKS: list[Callable[[World], None]] = [
    files_come_back, quantum_attacker_gets_nothing, changes_are_noticed, reader_cannot_rewrite_a_file,
    files_cannot_be_swapped, strangers_are_kept_out, removed_readers_are_locked_out, cannot_be_forced_back,
    upgrade_is_complete, stolen_disk_shows_nothing, passwords_matter, keys_are_fresh, web_app_keeps_people_apart,
]


def run_check(check: Callable[[World], None]) -> str | None:
    """Return None if the promise holds, or why it doesn't."""
    with tempfile.TemporaryDirectory() as folder:
        try:
            check(World(folder))
        except Broken as why:
            return str(why)
        except Exception as error:  # a crash also means something is wrong
            return f"crashed: {type(error).__name__}: {error}"
    return None
