# Results

Made by `python -m proof.run` on Linux x86_64, Python 3.13.18. The raw numbers are in `results.json`.

## Does the vault hold?

The attacker is handed the old-style private keys (RSA-2048 and X25519), standing in for a quantum computer that doesn't exist yet. 100 files.

| Vault | Files opened by the attacker |
| --- | --- |
| Old: RSA-2048 | 100 of 100 |
| New: X25519 + ML-KEM-768 | 0 of 100 |
| New, if the attacker also had the ML-KEM key | 100 of 100 |

The last row shows the attack code works, so the zero above it means something.
The owner could still open 100 of 100 files after the upgrade.

## Do the checks notice mistakes?

All 13 of 13 checks pass on the real vault. Then 20 copies were broken on purpose.

- **First try: 18 of 20 caught.** The checks were written before the broken vaults.
- **After improving two checks: 20 of 20.** This number is less impressive, because the checks were fixed with the misses in view.

| Mistake | First try | Now |
| --- | --- | --- |
| Creates the ML-KEM key but never uses it | caught | caught |
| Keeps a second copy of each file key, locked the old way, 'for compatibility' | caught | caught |
| Accepts files that ask for the old encryption, if their signature is fine | missed | caught |
| The upgrade copies files over but never deletes the old ones | caught | caught |
| The upgrade writes readable temporary files and forgets them | caught | caught |
| Makes the file key from the file's id instead of at random | caught | caught |
| Uses one file key for every file | caught | caught |
| Uses the same nonce every time | caught | caught |
| Makes 128-bit file keys | caught | caught |
| Makes file keys with only 16 random bits, padded to full length | missed | caught |
| Stores private keys without locking them | caught | caught |
| Stores file names as plain text, for faster searching | caught | caught |
| Makes password guessing cheap | caught | caught |
| Never checks signatures | caught | caught |
| Signs the file's details but not its contents | caught | caught |
| Never checks that a file is the one that was asked for | caught | caught |
| Lets any reader share, remove readers and delete | caught | caught |
| Removing a reader only hides the file from them | caught | caught |
| Signing out clears the browser but leaves the session open | caught | caught |
| Never slows down password guessing | caught | caught |

## The quantum attack on toy keys

| Toy key N | Found | Qubits (simulated) | Runs that gave the answer | Random numbers instead |
| --- | --- | --- | --- | --- |
| 15 | 3 x 5 | 12 | 48% | 16% |
| 21 | 3 x 7 | 15 | 35% | 5% |
| 33 | 3 x 11 | 18 | 40% | 3% |
| 35 | 5 x 7 | 18 | 50% | 7% |

1000 runs each. Any laptop can factor these numbers without quantum computing. This shows the algorithm, not a threat to real keys.

## What does the protection cost?

| File size | Style | Extra bytes | Save (ms) | Open (ms) |
| --- | --- | --- | --- | --- |
| 1,000 | old | 540 | 1.29 | 0.53 |
| 1,000 | new | 7,960 | 1.84 | 0.47 |
| 1,000,000 | old | 540 | 3.88 | 1.85 |
| 1,000,000 | new | 7,960 | 6.12 | 3.39 |

Middle value of 200 tries, database included. The new vault also locks file names and signs each share, which the old one doesn't.
