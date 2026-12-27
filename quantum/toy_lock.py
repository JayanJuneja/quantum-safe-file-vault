"""A file locked with a toy RSA key, small enough for Shor's algorithm to break.

Not safe for anything: the secret is one of at most 35 numbers, so a person could
guess it. It is here so the quantum attack has a real file to open at the end.
"""

from __future__ import annotations

import math
import os
import secrets
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .shor import QuantumRun, factor

TOY_KEYS = {15: (3, 5), 21: (3, 7), 33: (3, 11), 35: (5, 7)}


@dataclass(frozen=True)
class ToyLockedFile:
    """Everything an attacker could copy. The factors are not in here."""

    n: int
    e: int
    locked_secret: int
    nonce: bytes
    body: bytes


def _file_key(secret: int) -> bytes:
    return HKDF(hashes.SHA256(), 32, None, b"toy-lock").derive(secret.to_bytes(4, "big"))


def _phi(p: int, q: int) -> int:
    return (p - 1) * (q - 1)


def lock(n: int, data: bytes) -> ToyLockedFile:
    p, q = TOY_KEYS[n]
    e = next(e for e in range(3, n) if math.gcd(e, _phi(p, q)) == 1)
    secret = 2 + secrets.randbelow(n - 3)
    nonce = os.urandom(12)
    return ToyLockedFile(n, e, pow(secret, e, n), nonce, AESGCM(_file_key(secret)).encrypt(nonce, data, None))


def quantum_open(locked: ToyLockedFile, seed: int = 1) -> tuple[bytes, tuple[int, int], QuantumRun]:
    """Open the file knowing only what an attacker could copy."""
    (p, q), run = factor(locked.n, seed=seed)
    d = pow(locked.e, -1, _phi(p, q))
    secret = pow(locked.locked_secret, d, locked.n)
    return AESGCM(_file_key(secret)).decrypt(locked.nonce, locked.body, None), (p, q), run
