"""Shor's algorithm, breaking toy RSA keys in a quantum simulator.

RSA is safe as long as nobody can split N = p * q. Shor's idea is that splitting N
becomes easy once you know how long the sequence a^0, a^1, a^2 ... mod N takes to
repeat. Finding that length (the "period") is the only step that needs a quantum
computer. Everything after it is school arithmetic.

This is a simulation. The circuit follows the real algorithm, but it builds the
"multiply by a, mod N" step as a lookup table that doubles with every extra bit of
N, so it only works for toy numbers. It never uses p, q or the period.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from fractions import Fraction

import numpy as np
from qiskit import QuantumCircuit, transpile
from qiskit.circuit.library import UnitaryGate
from qiskit.synthesis.qft import synth_qft_full
from qiskit_aer import AerSimulator


@dataclass(frozen=True)
class QuantumRun:
    n: int
    a: int
    qubits: int
    counts: dict[int, int]  # measured number -> how often
    counting_bits: int


def controlled_multiply(factor: int, n: int, bits: int) -> UnitaryGate:
    """If the control qubit is 1, turn x into factor * x mod n."""
    size = 2**bits
    table = np.zeros((2 * size, 2 * size))
    for x in range(size):
        table[2 * x, 2 * x] = 1
        result = factor * x % n if x < n else x
        table[2 * result + 1, 2 * x + 1] = 1
    return UnitaryGate(table, label=f"x{factor} mod {n}")


def period_circuit(a: int, n: int) -> QuantumCircuit:
    bits = n.bit_length()
    counting = 2 * bits
    circuit = QuantumCircuit(counting + bits, counting)
    circuit.h(range(counting))  # try every exponent at once
    circuit.x(counting)  # start the work register at 1
    for k in range(counting):
        gate = controlled_multiply(pow(a, 2**k, n), n, bits)
        circuit.append(gate, [k, *range(counting, counting + bits)])
    circuit.append(synth_qft_full(counting, inverse=True).to_gate(label="QFT^-1"), range(counting))
    circuit.measure(range(counting), range(counting))
    return circuit


def run_quantum(a: int, n: int, shots: int, seed: int) -> QuantumRun:
    if math.gcd(a, n) != 1:
        raise ValueError("a shares a factor with n, so no quantum step would be needed")
    circuit = period_circuit(a, n)
    simulator = AerSimulator(method="statevector", seed_simulator=seed)
    result = simulator.run(transpile(circuit, simulator, optimization_level=0), shots=shots).result()
    counts = {int(bits, 2): count for bits, count in result.get_counts().items()}
    return QuantumRun(n, a, circuit.num_qubits, counts, circuit.num_clbits)


def factors_from(measured: int, counting_bits: int, a: int, n: int) -> tuple[int, int] | None:
    """The ordinary arithmetic after the quantum step."""
    period = Fraction(measured, 2**counting_bits).limit_denominator(n).denominator
    if period % 2 or pow(a, period, n) != 1:
        return None
    factor = math.gcd(pow(a, period // 2, n) - 1, n)
    return tuple(sorted((factor, n // factor))) if 1 < factor < n else None


def success_rate(run: QuantumRun) -> float:
    good = sum(c for m, c in run.counts.items() if factors_from(m, run.counting_bits, run.a, run.n))
    return good / sum(run.counts.values())


def guessing_rate(run: QuantumRun) -> float:
    """How often the same arithmetic works on evenly random numbers instead."""
    size = 2**run.counting_bits
    return sum(1 for m in range(size) if factors_from(m, run.counting_bits, run.a, run.n)) / size


def factor(n: int, seed: int = 1, shots: int = 100, tries: int = 10) -> tuple[tuple[int, int], QuantumRun]:
    """Split n using the quantum step. Lucky classical guesses are not counted."""
    rng = random.Random(seed)
    choices = [a for a in range(2, n - 1) if math.gcd(a, n) == 1]
    for a in rng.sample(choices, min(tries, len(choices))):
        run = run_quantum(a, n, shots, seed)
        for measured in sorted(run.counts, key=run.counts.get, reverse=True):
            found = factors_from(measured, run.counting_bits, a, n)
            if found:
                return found, run
    raise RuntimeError(f"no factors of {n} found in {tries} tries")
