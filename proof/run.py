"""Run every measurement and save the results.

    python -m proof.run

Writes results/results.json and results/RESULTS.md. Takes about a minute.
"""

from __future__ import annotations

import json
import os
import platform
import statistics
import sys
import tempfile
import time
import warnings
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from quantum.shor import guessing_rate, run_quantum, success_rate
from quantum.toy_lock import TOY_KEYS, lock, quantum_open
from vault.legacy import LegacyVault, upgrade
from vault.store import Vault

from .attacker import attack_new_vault, attack_old_vault
from .checks import CHECKS, run_check
from .mutants import MUTANTS

RESULTS = Path(__file__).parent.parent / "results"
PASSWORD = "correct horse battery"
COST = 2**14
FILES = 100
SHOTS = 1000
REPEATS = 200


def attack_both(count: int = FILES) -> dict:
    """The same files, the same attacker, before and after the upgrade."""
    with tempfile.TemporaryDirectory() as folder:
        old = LegacyVault(f"{folder}/old.db", COST)
        old.create_user("ann", PASSWORD)
        rsa_key = old.login("ann", PASSWORD)
        want = {}
        for i in range(count):
            data = os.urandom(1 + 97 * i)
            want[old.upload(rsa_key, "ann", f"{i}.bin", data)] = data
        old_opened = attack_old_vault(old, "ann", rsa_key)
        new = Vault(f"{folder}/new.db", COST)
        new.create_user("ann", PASSWORD)
        me = new.login("ann", PASSWORD)
        moved = upgrade(old, "ann", PASSWORD, new, me)
        keys = me.identity
        opened = attack_new_vault(new.path, "ann", x25519_key=keys.x25519, old_rsa_key=rsa_key)
        control = attack_new_vault(new.path, "ann", x25519_key=keys.x25519, mlkem_key=keys.mlkem)
        return {
            "files": count,
            "old_vault_opened": sum(old_opened.get(i) == d for i, d in want.items()),
            "new_vault_opened": len(opened),
            "control_opened_with_mlkem_key_too": sum(control.get(moved[i]) == d for i, d in want.items()),
            "owner_can_still_open": sum(new.open(me, moved[i])[1] == d for i, d in want.items()),
        }


def try_mutant(index: int) -> dict:
    warnings.simplefilter("ignore")
    m = MUTANTS[index]
    with m.active():
        found = {c.__name__: why for c in CHECKS if (why := run_check(c))}
    return {
        "name": m.name, "mistake": m.mistake, "caught": bool(found),
        "still_works_for_users": "files_come_back" not in found, "caught_by": found,
    }


def quantum_results() -> list[dict]:
    rows = []
    for n in TOY_KEYS:
        text, (p, q), first = quantum_open(lock(n, b"toy file"))
        run = run_quantum(first.a, n, SHOTS, seed=7)
        rows.append({
            "n": n, "found": [p, q], "file_opened": text == b"toy file", "a": run.a, "qubits": run.qubits,
            "shots": SHOTS, "success_rate": success_rate(run), "random_guess_rate": guessing_rate(run),
        })
    return rows


def _middle(action) -> float:
    times = []
    for _ in range(REPEATS):
        start = time.perf_counter()
        action()
        times.append((time.perf_counter() - start) * 1000)
    return round(statistics.median(times), 3)


def cost(size: int) -> dict:
    """Time and space for one file, database included, old style against new."""
    data = os.urandom(size)
    with tempfile.TemporaryDirectory() as folder:
        old = LegacyVault(f"{folder}/old.db", COST)
        old.create_user("ann", PASSWORD)
        rsa_key = old.login("ann", PASSWORD)
        new = Vault(f"{folder}/new.db", COST)
        new.create_user("ann", PASSWORD)
        me = new.login("ann", PASSWORD)
        old.upload(rsa_key, "ann", "f", data)
        new_id = new.upload(me, "f", data)
        row = old.rows("ann")[0]
        old_extra = len(row["wrapped_key"]) + len(row["sealed_body"]) + len(row["signature"]) - size
        with new._db() as db:
            f = db.execute("SELECT * FROM files").fetchone()
            s = db.execute("SELECT * FROM shares").fetchone()
        new_extra = sum(map(len, (f["header"], f["sealed_name"], f["sealed_body"], f["signature"], s["wrapped_key"], s["signature"]))) - size
        return {
            "file_bytes": size,
            "old": {"extra_bytes": old_extra, "open_ms": _middle(lambda: old.open_row(rsa_key, old.rows("ann")[0])),
                    "save_ms": _middle_save(folder, "old", data)},
            "new": {"extra_bytes": new_extra, "open_ms": _middle(lambda: new.open(me, new_id)),
                    "save_ms": _middle_save(folder, "new", data)},
        }


def _middle_save(folder: str, kind: str, data: bytes) -> float:
    if kind == "old":
        v = LegacyVault(f"{folder}/save-old.db", COST)
        v.create_user("ann", PASSWORD)
        key = v.login("ann", PASSWORD)
        return _middle(lambda: v.upload(key, "ann", "f", data))
    v = Vault(f"{folder}/save-new.db", COST)
    v.create_user("ann", PASSWORD)
    me = v.login("ann", PASSWORD)
    return _middle(lambda: v.upload(me, "f", data))


def report(r: dict) -> str:
    a, m = r["attack"], r["mutants"]
    first = r["first_round"]
    lines = [
        "# Results", "",
        f"Made by `python -m proof.run` on {r['machine']}. The raw numbers are in `results.json`.", "",
        "## Does the vault hold?", "",
        f"The attacker is handed the old-style private keys (RSA-2048 and X25519), standing in for a quantum computer that doesn't exist yet. {a['files']} files.", "",
        "| Vault | Files opened by the attacker |", "| --- | --- |",
        f"| Old: RSA-2048 | {a['old_vault_opened']} of {a['files']} |",
        f"| New: X25519 + ML-KEM-768 | {a['new_vault_opened']} of {a['files']} |",
        f"| New, if the attacker also had the ML-KEM key | {a['control_opened_with_mlkem_key_too']} of {a['files']} |", "",
        "The last row shows the attack code works, so the zero above it means something.",
        f"The owner could still open {a['owner_can_still_open']} of {a['files']} files after the upgrade.", "",
        "## Do the checks notice mistakes?", "",
        f"All {r['checks_passed']} of {r['checks_total']} checks pass on the real vault. Then 20 copies were broken on purpose.", "",
        f"- **First try: {first['caught']} of {first['total']} caught.** The checks were written before the broken vaults.",
        f"- **After improving two checks: {m['caught']} of {m['total']}.** This number is less impressive, because the checks were fixed with the misses in view.", "",
        "| Mistake | First try | Now |", "| --- | --- | --- |",
        *[f"| {x['mistake']} | {'missed' if x['name'] in first['missed'] else 'caught'} | {'caught' if x['caught'] else 'missed'} |" for x in m["each"]], "",
        "## The quantum attack on toy keys", "",
        "| Toy key N | Found | Qubits (simulated) | Runs that gave the answer | Random numbers instead |", "| --- | --- | --- | --- | --- |",
        *[f"| {q['n']} | {q['found'][0]} x {q['found'][1]} | {q['qubits']} | {q['success_rate']:.0%} | {q['random_guess_rate']:.0%} |" for q in r["quantum"]], "",
        f"{SHOTS} runs each. Any laptop can factor these numbers without quantum computing. This shows the algorithm, not a threat to real keys.", "",
        "## What does the protection cost?", "",
        "| File size | Style | Extra bytes | Save (ms) | Open (ms) |", "| --- | --- | --- | --- | --- |",
        *[f"| {c['file_bytes']:,} | {k} | {c[k]['extra_bytes']:,} | {c[k]['save_ms']:.2f} | {c[k]['open_ms']:.2f} |" for c in r["cost"] for k in ("old", "new")], "",
        f"Middle value of {REPEATS} tries, database included. The new vault also locks file names and signs each share, which the old one doesn't.", "",
    ]
    return "\n".join(lines)


def main() -> None:
    warnings.simplefilter("ignore")
    print("Timing...", flush=True)  # first and alone, so nothing else slows it down
    costs = [cost(1_000), cost(1_000_000)]
    print("Attacking 100 files...", flush=True)
    attack = attack_both()
    print("Quantum attack...", flush=True)
    quantum = quantum_results()
    print("Checking the vault and 20 broken ones...", flush=True)
    passed = {c.__name__: run_check(c) for c in CHECKS}
    with ProcessPoolExecutor(max_workers=min(4, os.cpu_count() or 1)) as pool:
        each = list(pool.map(try_mutant, range(len(MUTANTS))))
    results = {
        "machine": f"{platform.system()} {platform.machine()}, Python {platform.python_version()}",
        "attack": attack, "quantum": quantum, "cost": costs,
        "checks_passed": sum(v is None for v in passed.values()), "checks_total": len(CHECKS), "checks": passed,
        "first_round": json.loads((RESULTS / "first_round.json").read_text()),
        "mutants": {"caught": sum(x["caught"] for x in each), "total": len(each), "each": each},
    }
    (RESULTS / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    (RESULTS / "RESULTS.md").write_text(report(results))
    print(report(results))
    if results["checks_passed"] != len(CHECKS) or attack["new_vault_opened"]:
        sys.exit("A check failed on the real vault.")


if __name__ == "__main__":
    main()
