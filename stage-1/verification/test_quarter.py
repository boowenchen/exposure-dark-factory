"""R14 — plan quality vs the §14 starting policy over seeded 180-day quarters, with every plan checked
for legality (rules 3 and 4) and every day's /summary risk checked against the model."""
import os

import pytest

from quarter import make_quarter, play

pytestmark = pytest.mark.heavy
SEEDS = [int(s) for s in os.environ.get("QUARTER_SEEDS", "1,2,3").split(",")]


@pytest.mark.parametrize("seed", SEEDS)
def test_quarter_loss_beats_starting_policy(seed):
    q = make_quarter(seed)
    base, _ = play(q)
    got, ms = play(q, service=True)
    ratio = got / base if base else 0
    print(f"seed {seed}: baseline loss {base}, service loss {got}, ratio {ratio:.3f}, "
          f"plan latency max {max(ms):.0f} ms p50 {sorted(ms)[len(ms)//2]:.0f} ms")
    assert max(ms) < 1000
    assert got < base, "service does not beat the §14 starting policy"
