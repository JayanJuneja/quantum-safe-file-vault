"""The promises hold, and the checks notice when they're broken."""

import warnings

import pytest

from proof.checks import CHECKS, run_check
from proof.mutants import MUTANTS

warnings.simplefilter("ignore")


@pytest.mark.parametrize("check", CHECKS, ids=lambda c: c.__name__)
def test_the_vault_keeps_its_promise(check):
    assert run_check(check) is None


@pytest.mark.parametrize("mutant", MUTANTS, ids=lambda m: m.name)
def test_a_broken_vault_is_noticed(mutant):
    with mutant.active():
        assert any(run_check(check) for check in CHECKS)
