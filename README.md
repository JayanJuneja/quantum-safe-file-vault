# Quantum-Safe File Vault

A web app for storing and sharing files, using encryption designed to resist quantum computers. It comes with the attack it is built to stop.

| Attacker holding the old-style private keys | Files opened |
| --- | --- |
| Old vault (RSA-2048) | 100 of 100 |
| This vault (X25519 + ML-KEM-768) | 0 of 100 |
| This vault, if the attacker also had the ML-KEM key | 100 of 100 |

The last row is there to show the attack code works. All results, including what the checks missed, are in [results/RESULTS.md](results/RESULTS.md).

## Try it

You need Python 3.12 or newer.

```
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m vault.app      # then open http://127.0.0.1:8000
```

On a Mac you can double-click `start.command` instead. The **Attack lab** tab runs the quantum attack.

```
.venv/bin/python -m proof.demo 21  # the attack, in the terminal
.venv/bin/python -m pytest -q      # the tests
.venv/bin/python -m proof.run      # every measurement again
```

## How it works

1. Each file is locked with AES-256-GCM and its own random key.
2. That key is locked to each reader with X25519 **and** ML-KEM-768. Both have to be broken to get it.
3. The owner signs the file with ML-DSA-65, so changes are noticed.

ML-KEM and ML-DSA are the standards NIST published in 2024 to replace RSA and elliptic curves. They come from the [cryptography](https://cryptography.io) library. [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md) walks through the code.

## What the quantum part is, and isn't

- Shor's algorithm really runs, in a **simulator**, and breaks toy RSA keys (15, 21, 33 and 35). A laptop can factor those without quantum computing.
- No quantum computer can break full-size keys today. For those tests the attacker is **handed** the private keys a future one could work out.
- Shor's algorithm doesn't apply to ML-KEM, and no efficient quantum attack on it is known. That is not a proof that none exists.

## Limits

- It is a learning project with no outside security review. Don't keep real private files in it.
- The server is trusted while you are signed in, because it unlocks your keys in memory.
- Someone who can change the database could swap a person's public key before you share with them. Compare fingerprints to catch that.
- They could also delete files, or put back an older copy of the database.
- It can't help with weak passwords, a hacked computer, or files copied before an upgrade.
- It runs on your own computer over plain HTTP. Putting it online would need HTTPS.
