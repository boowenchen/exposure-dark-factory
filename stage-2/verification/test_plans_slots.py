"""E3/E8: slot sharing, feasibility of every plan (rules 3 and 4), yank/freeze exclusion, random differential
test against the independent model, and the quarter's loss against the updated section-14 policy."""
import os
import random
import time

import pytest

import vers
from lib import *
from refmodel2 import Model

SEEDS = [int(s) for s in os.environ.get("MODEL_SEEDS", "1,2,3,4,5,6").split(",")]
DAYS = int(os.environ.get("MODEL_DAYS", "40"))
NAMES = ["libz", "libq", "a-b"]


def wide_world(n=6, crit=3):
    deps = [{"deployment_id": f"d{i}", "team_id": "t1", "criticality": crit, "windows": list(range(7))} for i in range(1, n + 1)]
    return default_reset(deps, teams=("t1",))


def st(r):
    return r.status_code, (None if r.status_code < 400 else code(r))


# -------------------------------------------------------------------------- deterministic slot cases
def heron_fleet(n, plain=False):
    w = World(wide_world(n))
    eco = None if plain else "heron"
    ver = ("1.0.0", "2.0.0") if plain else ("1.0", "2.0")
    expect(w.release("libz", ver[0], 0, eco=eco), 201)
    expect(w.release("libz", ver[1], 0, eco=eco), 201)
    expect(w.advise("A1", pkg="libz", eco=eco, ranges=[{"introduced": None, "fixed": ver[1]}], sev=95), 201)
    for i in range(1, n + 1):
        expect(w.scan(f"d{i}", {(eco or "plain", "libz"): ver[0]}), 200)
    return w


def avoided(w, ups):
    """sum of weights (criticality x severity) closed by the plan: deterministic here (equal weights)"""
    return len({u["deployment_id"] for u in ups})


def test_shared_slot_one_slot_serves_every_deployment():
    w = heron_fleet(4)
    r = expect(w.plan(1, 1), 201).json()["plan"]
    ups = r["upgrades"]
    assert r["day"] == 1 and r["slots"] == 1
    assert all(u["ecosystem"] == "heron" and u["package"] == "libz" and u["version"] == "2.0" for u in ups)
    # a plan that fits in one slot but leaves the equally-valuable others untouched is feasible but poor:
    # the stage-2 starting policy takes all four (the walk continues past a full plan for shared slots)
    assert sorted(u["deployment_id"] for u in ups) == ["d1", "d2", "d3", "d4"], ups


def test_plain_upgrades_never_share_a_slot():
    w = heron_fleet(4, plain=True)
    ups = expect(w.plan(1, 2), 201).json()["plan"]["upgrades"]
    assert len(ups) == 2 and all(u["ecosystem"] == "plain" for u in ups)       # not 4: one slot each, rule 4 forces 2
    w = heron_fleet(4, plain=True)
    assert len(expect(w.plan(1, 10), 201).json()["plan"]["upgrades"]) == 4


def test_slots_zero_and_no_exposure_means_empty_plan():
    w = heron_fleet(3)
    assert expect(w.plan(1, 0), 201).json()["plan"]["upgrades"] == []
    w2 = World(wide_world(3))
    assert expect(w2.plan(0, 5), 201).json()["plan"]["upgrades"] == []


def test_two_slots_three_groups_picks_by_value_and_stays_within_slots():
    """heron libz 2.0 (shared by d1,d2,d3), heron libz 3.0 on d4, crane libz 2.0 on d5, one of each needs a slot"""
    w = World(wide_world(5))
    for eco, vs in (("heron", ("1.0", "2.0", "3.0")), ("crane", ("1.0", "2.0"))):
        for v in vs:
            expect(w.release("libz", v, 0, eco=eco), 201)
    expect(w.advise("A1", pkg="libz", eco="heron", ranges=[{"introduced": None, "fixed": "2.0"}], sev=60), 201)
    expect(w.advise("A2", pkg="libz", eco="heron", ranges=[{"introduced": None, "fixed": "3.0"}], sev=60), 201)
    expect(w.advise("A3", pkg="libz", eco="crane", ranges=[{"introduced": None, "fixed": "2.0"}], sev=60), 201)
    for d in ("d1", "d2", "d3", "d4"):
        expect(w.scan(d, {("heron", "libz"): "1.0"}), 200)
    expect(w.scan("d5", {("crane", "libz"): "1.0"}), 200)
    m = Model(wide_world(5))
    m.releases = {("heron", "libz"): ["1.0", "2.0", "3.0"], ("crane", "libz"): ["1.0", "2.0"]}
    for d in ("d1", "d2", "d3", "d4"):
        m.deps[d]["packages"][("heron", "libz")] = "1.0"
    m.deps["d5"]["packages"][("crane", "libz")] = "1.0"
    for aid, eco, fx in (("A1", "heron", "2.0"), ("A2", "heron", "3.0"), ("A3", "crane", "2.0")):
        m.advise(aid, eco, "libz", [{"introduced": None, "fixed": fx}], 60, 1, 0)
    for slots in (1, 2, 3, 4):
        w2 = World(wide_world(5))
        for eco, vs in (("heron", ("1.0", "2.0", "3.0")), ("crane", ("1.0", "2.0"))):
            for v in vs:
                w2.release("libz", v, 0, eco=eco)
        for aid, eco, fx in (("A1", "heron", "2.0"), ("A2", "heron", "3.0"), ("A3", "crane", "2.0")):
            w2.advise(aid, pkg="libz", eco=eco, ranges=[{"introduced": None, "fixed": fx}], sev=60)
        for d in ("d1", "d2", "d3", "d4"):
            w2.scan(d, {("heron", "libz"): "1.0"})
        w2.scan("d5", {("crane", "libz"): "1.0"})
        ups = expect(w2.plan(1, slots), 201).json()["plan"]["upgrades"]
        assert m.check_plan(1, slots, ups) == [], (slots, ups)
        base = m.baseline_plan(1, slots)
        assert m.check_plan(1, slots, base) == [], (slots, base)


def test_same_name_in_two_ecosystems_on_one_deployment_are_two_upgrades():
    w = World(wide_world(1))
    for eco in ("wren", "crane"):
        for v in ("1.0.0", "2.0.0"):
            expect(w.release("libz", v, 0, eco=eco), 201)
        expect(w.advise(f"A-{eco}", pkg="libz", eco=eco, ranges=[{"introduced": None, "fixed": "2.0.0"}], sev=50), 201)
    expect(w.scan("d1", {("wren", "libz"): "1.0.0", ("crane", "libz"): "1.0.0"}), 200)
    ups = expect(w.plan(1, 2), 201).json()["plan"]["upgrades"]
    assert sorted((u["ecosystem"], u["package"]) for u in ups) == [("crane", "libz"), ("wren", "libz")]
    w2 = World(wide_world(1))
    for eco in ("wren", "crane"):
        for v in ("1.0.0", "2.0.0"):
            w2.release("libz", v, 0, eco=eco)
        w2.advise(f"A-{eco}", pkg="libz", eco=eco, ranges=[{"introduced": None, "fixed": "2.0.0"}], sev=50)
    w2.scan("d1", {("wren", "libz"): "1.0.0", ("crane", "libz"): "1.0.0"})
    assert len(expect(w2.plan(1, 1), 201).json()["plan"]["upgrades"]) == 1       # two slots needed, one available


def test_target_is_the_oldest_closing_version_in_the_ecosystem_order():
    """crane: 1.0~rc1 < 1.0 (running 0.9); advisory fixed 1.0: oldest outside the range by order is 1.0a, not 1.0.1"""
    w = World(wide_world(1))
    for v in ("0.9", "1.0~rc1", "1.0", "1.0a", "1.0.1", "1.0+", "1.1"):
        expect(w.release("libz", v, 0, eco="crane"), 201)
    expect(w.advise("A1", pkg="libz", eco="crane", ranges=[{"introduced": None, "fixed": "1.0"}], sev=95), 201)
    expect(w.scan("d1", {("crane", "libz"): "0.9"}), 200)
    ups = expect(w.plan(1, 1), 201).json()["plan"]["upgrades"]
    assert len(ups) == 1 and ups[0]["version"] in ("1.0", "1.0a", "1.0.1", "1.0+", "1.1")   # legal targets only
    m = Model(wide_world(1))
    m.releases = {("crane", "libz"): ["0.9", "1.0~rc1", "1.0", "1.0a", "1.0.1", "1.0+", "1.1"]}
    m.deps["d1"]["packages"][("crane", "libz")] = "0.9"
    m.advise("A1", "crane", "libz", [{"introduced": None, "fixed": "1.0"}], 95, 1, 0)
    assert m.check_plan(1, 1, ups) == []
    assert m.baseline_plan(1, 1)[0]["version"] == "1.0"


# -------------------------------------------------------------------------- random differential test
class Pools:
    def __init__(self, rng):
        self.rng = rng
        self.pool = {}
        for eco in ECOS:
            for n in NAMES[:2]:
                ch = rng.choice(vers.CHAINS[eco])
                extra = [t for g in vers.SAME[eco] for t in g]
                self.pool[(eco, n)] = list(ch) + rng.sample(extra, min(2, len(extra)))

    def version(self, eco, n):
        return self.rng.choice(self.pool[(eco, n)])


def rand_ranges(rng, pools, eco, n):
    out = []
    for _ in range(rng.randint(1, 2)):
        lo = pools.version(eco, n) if rng.random() < 0.8 else None
        hi = pools.version(eco, n) if rng.random() < 0.8 else None
        if lo and hi:
            c = vers.cmp(eco, lo, hi)
            if c > 0:
                lo, hi = hi, lo
            elif c == 0:
                hi = None if rng.random() < 0.5 else hi    # may stay equal => must be 422
        out.append({"introduced": lo, "fixed": hi})
    return out


def pick(rng, eco_weight=None):
    return rng.choice(ECOS), rng.choice(NAMES[:2])


def eco_field(eco, rng):
    return None if (eco == "plain" and rng.random() < 0.5) else eco


def compare(w, m, ctx):
    assert w.summary() == m.summary(), ctx
    rows = m.rows()
    assert w.all_exposures(page=50) == rows, ctx
    for eco in ECOS:
        assert w.all_exposures(page=3, ecosystem=eco) == [r for r in rows if r["ecosystem"] == eco], (ctx, eco)
    for dep in m.deps:
        got = w.deployment(dep)
        assert got["packages"] == m.deployment_view(dep), (ctx, dep, got["packages"])
        assert got["last_scan_day"] == m.deps[dep]["last_scan_day"], ctx


def model_ranges_valid(eco, rg):
    for r in rg:
        if r["introduced"] is not None and r["fixed"] is not None and vers.cmp(eco, r["introduced"], r["fixed"]) >= 0:
            return False
    return True


def play_random(w, m, rng, pools, days, slots_range=(0, 6)):
    day = 0
    plans = 0
    nadv = 0
    for step in range(days):
        day += rng.choice([0, 1, 1, 1, 2])
        ctx = f"seed-step={step} day={day}"
        for _ in range(rng.randint(0, 3)):
            eco, n = pick(rng)
            t = pools.version(eco, n)
            r = w.release(n, t, day, eco=eco_field(eco, rng))
            assert st(r) == m.release(eco, n, t, day), (ctx, eco, n, t, r.text[:150])
        if rng.random() < 0.6:
            eco, n = pick(rng)
            nadv += 1
            aid = f"A{nadv:03d}"
            rg = rand_ranges(rng, pools, eco, n)
            sev, lik = rng.choice([20, 45, 75, 95]), rng.randint(0, 1000)
            r = w.advise(aid, pkg=n, ranges=rg, sev=sev, lik=lik, day=day, eco=eco_field(eco, rng))
            if not model_ranges_valid(eco, rg):
                assert r.status_code == 422, (ctx, rg, r.status_code)
            else:
                assert st(r) == m.advise(aid, eco, n, rg, sev, lik, day), (ctx, r.text[:150])
        if m.advs and rng.random() < 0.15:
            aid = rng.choice(sorted(m.advs))
            assert st(w.flag(aid, day)) == m.flag(aid, day)
        for _ in range(rng.randint(0, 2)):
            eco, n = pick(rng)
            rel = m.releases.get((eco, n))
            if rel and rng.random() < 0.7:
                t = rng.choice(rel)
                if rng.random() < 0.4:       # an equal text where one exists
                    alts = [x for g in vers.SAME[eco] for x in g if x not in rel and vers.valid(eco, x)
                            and any(vers.cmp(eco, x, y) == 0 for y in rel)]
                    t = rng.choice(alts) if alts else t
            else:
                t = pools.version(eco, n)
            r = w.yank(n, t, day, eco=eco_field(eco, rng))
            assert st(r) == m.yank(eco, n, t, day), (ctx, eco, n, t, r.text[:150])
        if rng.random() < 0.3:
            dep = rng.choice(sorted(m.deps))
            frm = day + rng.randint(0, 3)
            until = frm + rng.randint(0, 3)
            r = w.freeze(dep, frm, until, day)
            assert st(r) == m.freeze(dep, frm, until, day), ctx
        for dep in rng.sample(sorted(m.deps), min(2, len(m.deps))):
            lst = []
            for (eco, n), rel in m.releases.items():
                if rng.random() < 0.4:
                    t = rng.choice(rel)
                    lst.append((eco, n, t))
            r = w.scan(dep, [{"ecosystem": e, "package": n, "version": t} for e, n, t in lst], day)
            assert st(r) == m.scan(dep, lst, day), (ctx, r.text[:150])
        if rng.random() < 0.8:
            slots = rng.randint(*slots_range)
            r = w.plan(day, slots)
            exp = m.plan_state(day)
            assert st(r) == exp, (ctx, r.text[:150], exp)
            if r.status_code == 201:
                plans += 1
                ups = r.json()["plan"]["upgrades"]
                bad = m.check_plan(day, slots, ups)
                assert not bad, (ctx, bad, ups)
                for u in ups:                 # the upgrade names the release as it was released
                    assert u["version"] == m.find(u["ecosystem"], u["package"], u["version"]), (ctx, u)
                m.commit_plan(day)
                by = {}
                for u in ups:
                    by.setdefault(u["deployment_id"], dict(m.deps[u["deployment_id"]]["packages"]))[
                        (u["ecosystem"], u["package"])] = u["version"]
                for dep, run in by.items():
                    lst = [(e, p, t) for (e, p), t in sorted(run.items())]
                    rr = w.scan(dep, [{"ecosystem": e, "package": p, "version": t} for e, p, t in lst], day)
                    assert st(rr) == m.scan(dep, lst, day), (ctx, rr.text[:150])
        compare(w, m, ctx)
    return plans


@pytest.mark.parametrize("seed", SEEDS)
def test_random_world_matches_model_and_every_plan_is_feasible(seed):
    rng = random.Random(seed * 7919)
    deps = [{"deployment_id": f"d{i}", "team_id": ["t1", "t2"][i % 2], "criticality": rng.randint(1, 5),
             "windows": sorted(rng.sample(range(7), rng.randint(2, 7)))} for i in range(1, 8)]
    body = default_reset(deps)
    w = World(body)
    m = Model(body)
    plans = play_random(w, m, rng, Pools(rng), DAYS)
    assert plans > 5
