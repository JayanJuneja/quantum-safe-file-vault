"""The attacker: someone with a stolen database and a future quantum computer.

A large enough quantum computer could work out RSA and X25519 private keys from the
public ones. None exists yet, so we hand those keys to the attacker instead. The
attacker never gets a password or an ML-KEM key.

`BOTH halves` below exists only to test the attacker: given the ML-KEM key too, the
very same code must open the files. If it didn't, "the attack failed" would prove
nothing.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from contextlib import closing

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import mlkem, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from vault import crypto
from vault.crypto import PublicIdentity, VaultError
from vault.legacy import OAEP, LegacyVault

MLKEM_CT = 1088
X25519_CT = 32


def attack_old_vault(vault: LegacyVault, owner: str, rsa_key: rsa.RSAPrivateKey) -> dict[str, bytes]:
    """With the RSA key the quantum computer worked out, just open everything."""
    opened = {}
    for row in vault.rows(owner):
        try:
            opened[row["id"]] = LegacyVault.open_row(rsa_key, row)
        except VaultError:
            pass
    return opened


# HPKE (RFC 9180) and the X-Wing combiner, written out so the attacker can put in
# whatever ML-KEM secret it likes instead of the real one.


def _extract(salt: bytes, suite: bytes, label: bytes, value: bytes) -> bytes:
    return hmac.digest(salt or b"\0" * 32, b"HPKE-v1" + suite + label + value, "sha256")


def _expand(key: bytes, suite: bytes, label: bytes, info: bytes, length: int) -> bytes:
    info = length.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.digest(key, block + info + bytes([i]), "sha256")
        out, i = out + block, i + 1
    return out[:length]


def _hpke_open(shared: bytes, sealed: bytes, info: bytes) -> bytes | None:
    suite = b"HPKE" + bytes.fromhex("647a" "0001" "0002")  # X-Wing, HKDF-SHA256, AES-256-GCM
    context = b"\0" + _extract(b"", suite, b"psk_id_hash", b"") + _extract(b"", suite, b"info_hash", info)
    secret = _extract(shared, suite, b"secret", b"")
    key = _expand(secret, suite, b"key", context, 32)
    nonce = _expand(secret, suite, b"base_nonce", context, 12)
    try:
        return AESGCM(key).decrypt(nonce, sealed, b"")
    except InvalidTag:
        return None


def _combine(mlkem_secret: bytes, x_secret: bytes, x_ct: bytes, x_public: bytes) -> bytes:
    return hashlib.sha3_256(mlkem_secret + x_secret + x_ct + x_public + b"\\.//^\\").digest()


def recover_file_key(
    wrapped: bytes,
    public: PublicIdentity,
    info: bytes,
    x25519_key: x25519.X25519PrivateKey | None = None,
    mlkem_key: mlkem.MLKEM768PrivateKey | None = None,
) -> bytes | None:
    """Try to get the file key with whichever private keys the attacker has."""
    if len(wrapped) < MLKEM_CT + X25519_CT + 16:
        return None
    m_ct, x_ct, sealed = wrapped[:MLKEM_CT], wrapped[MLKEM_CT : MLKEM_CT + X25519_CT], wrapped[MLKEM_CT + X25519_CT :]
    guesses = [b"", b"\0" * 32, hashlib.sha3_256(m_ct).digest(), hashlib.sha3_256(public.mlkem).digest()]
    mlkem_secrets = [mlkem_key.decapsulate(m_ct)] if mlkem_key else guesses
    x_secrets = guesses[:2]
    if x25519_key:
        x_secrets = [x25519_key.exchange(x25519.X25519PublicKey.from_public_bytes(x_ct))]
        # Maybe the vault only looked quantum-safe and used X25519 by itself.
        for part in (wrapped, wrapped[MLKEM_CT:]):
            for aead in (hpke.AEAD.AES_256_GCM, hpke.AEAD.AES_128_GCM):
                try:
                    return hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, aead).decrypt(part, x25519_key, info=info)
                except (InvalidTag, ValueError):
                    pass
    for m in mlkem_secrets:
        for x in x_secrets:
            key = _hpke_open(_combine(m, x, x_ct, public.x25519), sealed, info)
            if key:
                return key
    return None


def attack_new_vault(
    path: str,
    victim: str,
    x25519_key: x25519.X25519PrivateKey | None = None,
    mlkem_key: mlkem.MLKEM768PrivateKey | None = None,
    old_rsa_key: rsa.RSAPrivateKey | None = None,
    known_file_keys: tuple[bytes, ...] = (),
) -> dict[str, bytes]:
    """Read the stolen database directly and open whatever will open."""
    with closing(sqlite3.connect(path)) as db:
        db.row_factory = sqlite3.Row
        user = db.execute("SELECT * FROM users WHERE name=?", (victim,)).fetchone()
        rows = db.execute(
            "SELECT f.*, s.wrapped_key FROM files f JOIN shares s ON s.file_id=f.id WHERE s.reader=?", (victim,)
        ).fetchall()
        blobs = _all_blobs(db)
    public = PublicIdentity.from_json(user["public_identity"])
    leaked = []
    if old_rsa_key:  # is an old-style copy of a file key still lying around?
        for blob in blobs:
            for piece in (blob[-256:], blob[:256]):
                try:
                    leaked.append(old_rsa_key.decrypt(piece, OAEP))
                except ValueError:
                    pass
    opened = {}
    for row in rows:
        header = json.loads(row["header"])
        info = crypto._wrap_context(row["id"], header.get("epoch", 1), victim)
        keys = [
            recover_file_key(row["wrapped_key"], public, info, x25519_key, mlkem_key),
            *leaked,
            *known_file_keys,
            b"\0" * 32,
            hashlib.sha256(row["id"].encode()).digest(),
            hashlib.sha3_256(row["id"].encode()).digest(),
        ]
        for key in keys:
            if key and len(key) in (16, 24, 32):
                body = row["sealed_body"]
                try:
                    opened[row["id"]] = AESGCM(key).decrypt(body[:12], body[12:], row["header"].encode() + b"|body")
                    break
                except InvalidTag:
                    pass
    return opened


def _all_blobs(db: sqlite3.Connection) -> list[bytes]:
    blobs = []
    for (table,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
        for row in db.execute(f'SELECT * FROM "{table}"'):
            blobs += [value for value in row if isinstance(value, bytes) and len(value) >= 256]
    return blobs
