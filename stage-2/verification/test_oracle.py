"""Self-check of the oracle against hand-derived corpora (no service needed)."""
import itertools
import pytest
import vers

pytestmark = pytest.mark.oracle


@pytest.mark.parametrize("eco", vers.ECOS)
def test_valid(eco):
    for t in vers.VALID[eco]:
        assert vers.valid(eco, t), (eco, t)


@pytest.mark.parametrize("eco", vers.ECOS)
def test_invalid(eco):
    for t in vers.INVALID[eco]:
        assert not vers.valid(eco, t), (eco, t)


@pytest.mark.parametrize("eco", vers.ECOS)
def test_chains(eco):
    for ch in vers.CHAINS[eco]:
        for t in ch:
            assert vers.valid(eco, t), (eco, t)
        for a, b in itertools.combinations(ch, 2):
            assert vers.cmp(eco, a, b) < 0 and vers.cmp(eco, b, a) > 0, (eco, a, b)


@pytest.mark.parametrize("eco", vers.ECOS)
def test_same(eco):
    for g in vers.SAME[eco]:
        for a, b in itertools.product(g, g):
            assert vers.cmp(eco, a, b) == 0, (eco, a, b)


def test_length_limit():
    assert vers.valid("wren", "1.0.0-" + "a" * 58) and len("1.0.0-" + "a" * 58) == 64
    assert not vers.valid("wren", "1.0.0-" + "a" * 59)
    assert vers.valid("crane", "1" + "a" * 63) and not vers.valid("crane", "1" + "a" * 64)
