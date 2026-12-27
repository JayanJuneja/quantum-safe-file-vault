# How it works

Read these with the code open, in this order.

## 1. `vault/crypto.py`: the encryption

Start with `seal`. It locks data with AES-256-GCM. AES is not the part quantum computers threaten most: the best known quantum attack still leaves a 256-bit key far out of reach.

The weak spot is handing the file key to someone else. That is what RSA and X25519 are for, and what Shor's algorithm breaks. `wrap_key` uses X25519 and ML-KEM-768 together through a standard recipe called HPKE.

**Why both?** ML-KEM is newer. If someone finds a flaw in it, X25519 still protects the file against today's computers. If a quantum computer breaks X25519, ML-KEM still holds.

`_wrap_context` ties each locked key to one file and one reader, so it can't be reused elsewhere.

## 2. `vault/store.py`: the vault

`_unlock` is the most important function. Before a file opens, it checks:

1. you have a key entry for it,
2. the file uses the current encryption, with no "try the old way" fallback,
3. the details match the file you asked for,
4. the owner signed the file and signed your access to it.

`revoke` locks the file again with a new key. Hiding it wouldn't be enough, because the removed person may have saved the old key.

## 3. `quantum/shor.py`: the attack

RSA is safe while nobody can split N into p and q. Take a number `a` and look at a, a², a³... mod N. The results repeat. If you know how often, a little arithmetic gives you p and q.

For N = 15 and a = 7 the results are 7, 4, 13, 1, 7, 4, 13, 1... They repeat every 4. Half of that is 2, and 7² = 49. The largest number dividing both 49 - 1 and 15 is 3, so 15 = 3 x 5.

For real keys the repeat is far too long to find by trying. The quantum step finds it like this:

1. Put the counting qubits in a mix of every exponent at once.
2. Compute a^exponent mod N for all of them together.
3. The inverse Fourier transform turns the repeat into peaks you can measure.

`factors_from` turns a measured peak into p and q. `guessing_rate` runs the same arithmetic on random numbers, to show the quantum step is doing the work.

## 4. `proof/attacker.py`: the full-size attack

It reads the stolen database directly and never uses the vault's own unlocking code. It tries the keys it was handed, and common mistakes: a missing ML-KEM secret, a leftover RSA copy, a guessable file key.

The attacker is also run with the ML-KEM key added. This control caught a real bug: at first the attack failed even with every key, because of one wrong byte in the attack code. Without the control, that would have looked like a perfect result.

## 5. `proof/checks.py` and `proof/mutants.py`: testing the tests

There are 13 checks, one for each promise. `mutants.py` holds 20 vaults with one mistake each. They all still work for normal users.

The checks caught 18 of 20 at first. The two misses:

- **Old encryption accepted if signed.** The check changed a file's label, which also broke its lock, so the file was refused for the wrong reason. The better check builds a complete old-style file.
- **File keys with only 16 random bits.** The check only looked for repeats. The better one looks for bits that never change.

## Words to know

| Word | Meaning |
| --- | --- |
| ML-KEM-768 | New standard for agreeing on a secret key, built on lattice problems |
| ML-DSA-65 | New standard for signatures, also built on lattices |
| Harvest now, decrypt later | Copying locked data today to open once quantum computers can |
| Downgrade attack | Tricking a system into using its older, weaker encryption |
| Nonce | A number used once, so locking the same thing twice looks different |
