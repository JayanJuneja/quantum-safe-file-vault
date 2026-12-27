"""Every encryption decision the vault makes is in this file.

One file is protected in three layers:

1. The contents are locked with AES-256-GCM, using a fresh random key per file.
2. That file key is locked to each reader with HPKE, using X25519 and ML-KEM-768
   together. Both have to be broken to recover the key.
3. The owner signs the result with ML-DSA-65, so changes are noticed.

The algorithms come from the `cryptography` library. Nothing here is home-made.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

SUITE = "QSFV2-X25519-MLKEM768-AES256GCM-MLDSA65"
KEY_BYTES = 32
NONCE_BYTES = 12

_HPKE = hpke.Suite(
    hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM
)


class VaultError(Exception):
    """The vault refused. The message is safe to show to a user."""


def canonical(value: object) -> bytes:
    """Turn a value into bytes the same way every time, so it can be signed."""
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def unb64(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


# --- a person's keys ------------------------------------------------------


@dataclass(frozen=True)
class PublicIdentity:
    x25519: bytes
    mlkem: bytes
    mldsa: bytes

    def to_json(self) -> str:
        return canonical(
            {"x25519": b64(self.x25519), "mlkem": b64(self.mlkem), "mldsa": b64(self.mldsa)}
        ).decode()

    @classmethod
    def from_json(cls, text: str) -> PublicIdentity:
        raw = json.loads(text)
        return cls(unb64(raw["x25519"]), unb64(raw["mlkem"]), unb64(raw["mldsa"]))

    def fingerprint(self) -> str:
        return digest(self.x25519 + self.mlkem + self.mldsa)[:32]


@dataclass(frozen=True)
class Identity:
    x25519: x25519.X25519PrivateKey
    mlkem: mlkem.MLKEM768PrivateKey
    mldsa: mldsa.MLDSA65PrivateKey

    @classmethod
    def generate(cls) -> Identity:
        return cls(
            x25519.X25519PrivateKey.generate(),
            mlkem.MLKEM768PrivateKey.generate(),
            mldsa.MLDSA65PrivateKey.generate(),
        )

    def public(self) -> PublicIdentity:
        return PublicIdentity(
            self.x25519.public_key().public_bytes_raw(),
            self.mlkem.public_key().public_bytes_raw(),
            self.mldsa.public_key().public_bytes_raw(),
        )

    def to_bytes(self) -> bytes:
        return canonical(
            {
                "x25519": b64(self.x25519.private_bytes_raw()),
                "mlkem": b64(self.mlkem.private_bytes_raw()),
                "mldsa": b64(self.mldsa.private_bytes_raw()),
            }
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> Identity:
        raw = json.loads(data)
        return cls(
            x25519.X25519PrivateKey.from_private_bytes(unb64(raw["x25519"])),
            mlkem.MLKEM768PrivateKey.from_seed_bytes(unb64(raw["mlkem"])),
            mldsa.MLDSA65PrivateKey.from_seed_bytes(unb64(raw["mldsa"])),
        )


# --- layer 1: the contents ------------------------------------------------


def new_file_key() -> bytes:
    return os.urandom(KEY_BYTES)


def new_nonce() -> bytes:
    return os.urandom(NONCE_BYTES)


def seal(key: bytes, data: bytes, bound_to: bytes) -> bytes:
    """Lock data. `bound_to` is not secret, but opening fails if it changes."""
    nonce = new_nonce()
    return nonce + AESGCM(key).encrypt(nonce, data, bound_to)


def unseal(key: bytes, sealed: bytes, bound_to: bytes) -> bytes:
    if len(sealed) < NONCE_BYTES + 16:
        raise VaultError("This data is damaged or was changed.")
    try:
        return AESGCM(key).decrypt(sealed[:NONCE_BYTES], sealed[NONCE_BYTES:], bound_to)
    except InvalidTag:
        raise VaultError("This data is damaged or was changed.") from None


# --- layer 2: who can get the file key ------------------------------------


def _wrap_context(file_id: str, epoch: int, reader: str) -> bytes:
    return canonical({"suite": SUITE, "use": "wrap", "file": file_id, "epoch": epoch, "to": reader})


def wrap_key(file_key: bytes, reader_public: PublicIdentity, file_id: str, epoch: int, reader: str) -> bytes:
    public = hpke.MLKEM768X25519PublicKey(
        mlkem.MLKEM768PublicKey.from_public_bytes(reader_public.mlkem),
        x25519.X25519PublicKey.from_public_bytes(reader_public.x25519),
    )
    return _HPKE.encrypt(file_key, public, info=_wrap_context(file_id, epoch, reader))


def unwrap_key(wrapped: bytes, identity: Identity, file_id: str, epoch: int, reader: str) -> bytes:
    private = hpke.MLKEM768X25519PrivateKey(identity.mlkem, identity.x25519)
    try:
        return _HPKE.decrypt(wrapped, private, info=_wrap_context(file_id, epoch, reader))
    except (InvalidTag, ValueError):
        raise VaultError("This file's key is damaged or was changed.") from None


# --- layer 3: who wrote it ------------------------------------------------


def sign(identity: Identity, message: bytes) -> bytes:
    return identity.mldsa.sign(message)


def check_signature(public: PublicIdentity, signature: bytes, message: bytes) -> None:
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(public.mldsa).verify(signature, message)
    except (InvalidSignature, ValueError):
        raise VaultError("The owner's signature doesn't match, so this was changed.") from None


# --- passwords ------------------------------------------------------------


def key_from_password(password: str, salt: bytes, cost: int) -> bytes:
    """scrypt is slow and memory-heavy on purpose, to slow down guessing."""
    return Scrypt(salt=salt, length=KEY_BYTES, n=cost, r=8, p=1).derive(password.encode())
