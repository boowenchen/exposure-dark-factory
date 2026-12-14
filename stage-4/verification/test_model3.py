"""R1-R7 — randomized differential of the service against the independent stage-3 reference model:
requirements, via (cycles, diamonds, non-run packages), as_of time travel, deployments as_of, plan legality
(joint rule 3 + replaced rule 4) on every plan."""
import os
import random

import pytest

from lib3 import *
from refmodel3 import Model3

SEEDS = [int(s) for s in os.environ.get("MODEL_SEEDS", "1,2,3,4,5,6").split(",")]
DAYS = int(os.environ.get("MODEL_DAYS", "40"))
NAMES = ["a", "b", "c", "d", "e"]


def gen_reset(rng, ndep=6):
    deps = [{"deployment_id": f"d{i}", "team_id": rng.choice(["t1", "t2"]), "criticality": rng.randint(1, 5),
             "windows": sorted(rng.sample(range(7), rng.randint(2, 7)))} for i in range(ndep)]
    return default_reset(deps)


def rv(eco, rng, hi=3):
    a, b = rng.randint(1, hi), rng.randint(0, 2)
    return f"{a}.{b}.0" if eco in ("plain", "wren") else f"{a}.{b}"


def rrange(eco, rng):
    lo = rv(eco, rng) if rng.random() < 0.7 else None
    hi = rv(eco, rng) if rng.random() < 0.6 else None
    if lo and hi and vers.cmp(eco, lo, hi) >= 0:
        lo, hi = (hi, lo) if vers.cmp(eco, hi, lo) < 0 else (lo, None)
    return {"introduced": lo, "fixed": hi}


import vers   # noqa: E402


def norm_dep(j):
    j = dict(j)
    j["windows"] = sorted(j["windows"])
    return j


def sameresp(r, exp, ctx=""):
    st, err = exp
    assert r.status_code == st and (err is None or code(r) == err), (ctx, r.status_code, r.text[:300], exp)


def fixvia(x):
    """VIA_NULL_OK=1 tolerates via:null (reported defect) so later checks can proceed"""
    if os.environ.get("VIA_NULL_OK"):
        for r in x:
            if r.get("via") is None:
                r["via"] = []
    return x


def cmp_all(w, m, rng, ctx, as_of=None):
    p = {} if as_of is None else {"as_of": as_of}
    s = w.ops.get("/summary", params=p)
    assert s.status_code == 200, (ctx, s.text)
    assert s.json() == m.summary_at(as_of), (ctx, as_of)
    rows = m.rows_at(as_of)
    page = rng.choice([1, 3, 500])
    assert fixvia(w.all_exposures(page=page, **p)) == rows, (ctx, as_of)
    for t, c in w.teams.items():
        mine = [r for r in rows if m.deps[r["deployment_id"]]["team_id"] == t]
        assert fixvia(w.all_exposures(c, page=4, **p)) == mine, (ctx, t, as_of)
    for dep in m.deps:
        r = getdep(w, dep, **p)
        assert r.status_code == 200, (ctx, dep, r.text)
        assert norm_dep(r.json()["deployment"]) == m.deployment_at(dep, as_of), (ctx, dep, as_of)


@pytest.mark.parametrize("seed", SEEDS)
def test_random_world_matches_model(seed):
    rng = random.Random(seed * 7919)
    body = gen_reset(rng)
    w, m = World(body), Model3(body)
    day, n_adv, plans = 0, 0, 0
    for step in range(DAYS):
        day += rng.choice([0, 1, 1, 2])
        ctx = f"seed={seed} day={day} step={step}"
        for _ in range(rng.randint(0, 4)):
            eco = rng.choice(["plain", "wren", "heron"])
            pkg, ver = rng.choice(NAMES), rv(eco, rng)
            reqs = []
            if rng.random() < 0.6:
                for p in rng.sample([n for n in NAMES if n != pkg], rng.randint(1, 3)):
                    reqs.append((p, rrange(eco, rng)))
            payload = [{"package": p, "range": r} for p, r in reqs]
            r = rel(w, pkg, ver, day, eco=eco, requires=payload)
            exp = m.release3(eco, pkg, ver, day, reqs)
            sameresp(r, exp, ctx)
            if exp[0] == 201:
                got = r.json()["release"]
                assert got["requires"] == payload, ctx
        if rng.random() < 0.5 and m.releases:
            n_adv += 1
            eco = rng.choice(["plain", "wren", "heron"])
            aid = f"A{n_adv}"
            pkg = rng.choice(NAMES)
            rg = [rrange(eco, rng) for _ in range(rng.randint(1, 2))]
            sev, lik = rng.choice([30, 50, 75, 95, 100]), rng.randint(0, 1000)
            sameresp(w.advise(aid, pkg=pkg, ranges=rg, sev=sev, lik=lik, day=day, eco=eco),
                     m.advise(aid, eco, pkg, rg, sev, lik, day), ctx)
        if m.advs and rng.random() < 0.2:
            aid = rng.choice(sorted(m.advs))
            sameresp(w.flag(aid, day), m.flag(aid, day), ctx)
        if rng.random() < 0.12:
            dep = rng.choice(sorted(m.deps))
            f = {"criticality": rng.randint(1, 5)}
            if rng.random() < 0.5:
                f["windows"] = rng.sample(range(7), rng.randint(2, 7))
            sameresp(w.change(dep, day, **f), m.change(dep, day, **f), ctx)
        if rng.random() < 0.1:
            ks = [k for ks_ in m.releases.items() for k in [(ks_[0], t) for t in ks_[1]]]
            if ks:
                (eco, pkg), t = rng.choice(ks)
                sameresp(w.yank(pkg, t, day, eco=eco), m.yank(eco, pkg, t, day), ctx)
        if rng.random() < 0.08:
            dep = rng.choice(sorted(m.deps))
            frm = day + rng.randint(0, 2)
            until = frm + rng.randint(0, 3)
            sameresp(w.freeze(dep, frm, until, day), m.freeze(dep, frm, until, day), ctx)
        for dep in rng.sample(sorted(m.deps), rng.randint(0, 3)):
            pool = [(e, p, t) for (e, p), ts in m.releases.items() for t in ts]
            chosen = {}
            for e, p, t in rng.sample(pool, min(len(pool), rng.randint(0, 6))):
                chosen[(e, p)] = t
            pk = [{"ecosystem": e, "package": p, "version": t} for (e, p), t in chosen.items()]
            rng.shuffle(pk)
            r = w.scan(dep, pk, day)
            exp = m.scan(dep, [(e, p, t) for (e, p), t in chosen.items()], day)
            sameresp(r, exp, ctx)
        cmp_all(w, m, rng, ctx)
        if rng.random() < 0.3 and m.highest > 0:           # random past
            cmp_all(w, m, rng, ctx + " past", as_of=rng.randint(0, m.highest))
        if rng.random() < 0.7:
            slots = rng.choice([0, 1, 2, 3, 4, 6, 20])
            exp = m.plan_state(day)
            r = w.plan(day, slots)
            sameresp(r, exp, ctx)
            if exp[0] == 201:
                plan = r.json()["plan"]
                bad = m.check_plan3(day, slots, plan["upgrades"])
                assert not bad, (ctx, bad, plan)
                m.commit_plan(day)
                plans += 1
                cmp_all(w, m, rng, ctx + " after-plan")
                per = m.plan_ups(plan["upgrades"])
                for dep, ups in per.items():
                    pk = dict(m.deps[dep]["packages"]); pk.update(ups)
                    lst = [{"ecosystem": e, "package": p, "version": t} for (e, p), t in pk.items()]
                    sameresp(w.scan(dep, lst, day), m.scan(dep, [(e, p, t) for (e, p), t in pk.items()], day), ctx)
    # full history
    for d in range(0, m.highest + 1):
        cmp_all(w, m, rng, f"seed={seed} final as_of={d}", as_of=d)
    for bad in (m.highest + 1, -1, m.highest + 1000):
        expect(w.ops.get("/summary", params={"as_of": bad}), 422, "validation_failed")
    print(f"seed {seed}: exposures-ever={len(m.snaps)} plans={plans}")
