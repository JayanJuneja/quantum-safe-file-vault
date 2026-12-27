import math

import pytest

from quantum.shor import factor, factors_from, guessing_rate, run_quantum, success_rate
from quantum.toy_lock import TOY_KEYS, lock, quantum_open


@pytest.mark.parametrize("n", TOY_KEYS)
def test_opens_a_file_locked_with_a_toy_key(n):
    data, factors, _ = quantum_open(lock(n, b"hello"))
    assert data == b"hello" and factors == TOY_KEYS[n]


def test_the_quantum_step_beats_random_numbers():
    run = run_quantum(2, 21, shots=500, seed=3)
    assert success_rate(run) > 3 * guessing_rate(run)


def test_measured_peaks_match_the_period():
    # 7 repeats every 4 steps mod 15, so only multiples of 256 / 4 can be measured.
    assert set(run_quantum(7, 15, shots=200, seed=1).counts) == {0, 64, 128, 192}


def test_lucky_guesses_are_not_used():
    with pytest.raises(ValueError):
        run_quantum(3, 15, shots=1, seed=1)
    _, run = factor(35)
    assert math.gcd(run.a, 35) == 1


def test_a_useless_measurement_gives_nothing():
    assert factors_from(0, 8, 7, 15) is None
