"""The whole story in one run: break a toy key, then attack both vaults.

    python -m proof.demo        # in the terminal
    python -m proof.demo 21     # pick the toy key: 15, 21, 33 or 35
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from quantum.shor import guessing_rate, success_rate
from quantum.toy_lock import TOY_KEYS, lock, quantum_open
from vault.legacy import LegacyVault, upgrade
from vault.store import Vault

from .attacker import attack_new_vault, attack_old_vault

SIZES = tuple(TOY_KEYS)
SECRET = b"Meet at the old library at noon."
PASSWORD = "correct horse battery"
CHEAP = 2**14  # throwaway accounts don't need the slow password setting


def run_demo(n: int, seed: int = 1) -> dict:
    locked = lock(n, SECRET)
    opened, (p, q), run = quantum_open(locked, seed)

    with tempfile.TemporaryDirectory() as folder:
        old = LegacyVault(str(Path(folder) / "old.db"), CHEAP)
        old.create_user("ann", PASSWORD)
        rsa_key = old.login("ann", PASSWORD)
        for i in range(5):
            old.upload(rsa_key, "ann", f"note-{i}.txt", SECRET)
        old_opened = attack_old_vault(old, "ann", rsa_key)

        new = Vault(str(Path(folder) / "new.db"), CHEAP)
        new.create_user("ann", PASSWORD)
        session = new.login("ann", PASSWORD)
        moved = upgrade(old, "ann", PASSWORD, new, session)
        mine = session.identity
        new_opened = attack_new_vault(new.path, "ann", x25519_key=mine.x25519, old_rsa_key=rsa_key)
        control = attack_new_vault(new.path, "ann", x25519_key=mine.x25519, mlkem_key=mine.mlkem)

    return {
        "n": n, "p": p, "q": q, "a": run.a, "qubits": run.qubits,
        "shots": sum(run.counts.values()),
        "counts": [[m, c] for m, c in sorted(run.counts.items())],
        "outcomes": 2**run.counting_bits,
        "success_rate": success_rate(run), "guessing_rate": guessing_rate(run),
        "opened": opened.decode(),
        "old": [len(old_opened), 5], "new": [len(new_opened), len(moved)],
        "control": [len(control), len(moved)],
    }


def main() -> None:
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 15
    if n not in SIZES:
        sys.exit("Pick 15, 21, 33 or 35.")
    r = run_demo(n)
    print(f"1. QUANTUM ATTACK ON A TOY KEY (simulated, {r['qubits']} qubits)")
    print(f"   Public key N = {n}. Shor's algorithm with a = {r['a']} found {n} = {r['p']} x {r['q']}.")
    print(f"   {r['success_rate']:.0%} of quantum runs gave the answer. Random numbers would give {r['guessing_rate']:.0%}.")
    print(f"   The locked file says: {r['opened']!r}\n")
    print("2. FULL-SIZE VAULTS (the attacker is handed the old-style private keys,")
    print("   because no quantum computer can work them out yet)")
    print(f"   Old vault, RSA-2048:             {r['old'][0]} of {r['old'][1]} files opened")
    print(f"   New vault, X25519 + ML-KEM-768:  {r['new'][0]} of {r['new'][1]} files opened")
    print(f"   Same attacker plus the ML-KEM key: {r['control'][0]} of {r['control'][1]} (shows the attack code works)")


if __name__ == "__main__":
    main()
