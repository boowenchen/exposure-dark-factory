"""R5/R6/R7/R9 — differential test of the service against the independent reference model over
randomized worlds, with plan feasibility (rules 3 and 4) checked on every plan."""
import os
import random

import pytest

pytestmark = pytest.mark.skip(reason="stage-1 response shapes (no ecosystem/requires/via); superseded by test_model3.py")

from lib import *
from refmodel import Model

SEEDS = [int(s) for s in os.environ.get("MODEL_SEEDS", "1,2,3,4,5,6,7,8").split(",")]
DAYS = int(os.environ.get("MODEL_DAYS", "40"))
PKGS = ["libz", "libq", "a-b", "lib0"]


def gen_reset(rng, ndep=8):
    teams = ["t1", "t2", "t3"]
    deps = [{"deployment_id": f"d{i}", "team_id": rng.choice(teams), "criticality": rng.randint(1, 5),
             "windows": sorted(rng.sample(range(7), rng.randint(1, 7)))} for i in range(ndep)]
    return default_reset(deps, teams=teams)


def rand_version(rng):
    return f"{rng.randint(0, 2)}.{rng.randint(0, 11)}.{rng.randint(0, 3)}"


def rand_ranges(rng):
    out = []
    for _ in range(rng.randint(1, 3)):
        lo = rand_version(rng) if rng.random() < 0.8 else None
        hi = rand_version(rng) if rng.random() < 0.8 else None
        from refmodel import vt
        if lo and hi and vt(lo) >= vt(hi):
            lo, hi = (hi, lo) if vt(hi) < vt(lo) else (lo, None)
        out.append({"introduced": lo, "fixed": hi})
    return out


def norm(j):
    """windows are a set: order is not specified"""
    j = {"deployment": dict(j["deployment"])}
    j["deployment"]["windows"] = sorted(j["deployment"]["windows"])
    return j


def sameresp(r, exp):
    st, err = exp
    assert r.status_code == st and (err is None or code(r) == err), (r.status_code, r.text[:200], exp)


def compare(w, m, rng, ctx):
    assert w.summary() == m.summary(), ctx
    rows = m.exposure_rows()
    assert w.all_exposures(page=rng.choice([1, 2, 5, 500])) == rows, ctx
    for t, c in w.teams.items():
        mine = [r for r in rows if m.deps[r["deployment_id"]]["team_id"] == t]
        assert w.all_exposures(c, page=3) == mine, (ctx, t)
    if rows and rng.random() < 0.3:
        dep = rng.choice(rows)["deployment_id"]
        got = w.exposures(deployment_id=dep, limit=500).json()
        assert got["exposures"] == [r for r in rows if r["deployment_id"] == dep] and got["has_more"] is False


@pytest.mark.parametrize("seed", SEEDS)
def test_random_world_matches_model(seed):
    rng = random.Random(seed)
    body = gen_reset(rng)
    w = World(body)
    m = Model(body)
    day = 0
    n_adv = 0
    plan_sizes = []
    for step in range(DAYS):
        day += rng.choice([0, 1, 1, 1, 2])
        ctx = f"seed={seed} day={day} step={step}"
        for _ in range(rng.randint(0, 3)):
            pkg = rng.choice(PKGS)
            ver = rand_version(rng)
            r = w.release(pkg, ver, day)
            sameresp(r, m.release(pkg, ver, day))
        if rng.random() < 0.5:
            n_adv += 1
            aid = f"A{n_adv}" if rng.random() > 0.05 else "A1"
            args = dict(pkg=rng.choice(PKGS), ranges=rand_ranges(rng), sev=rng.choice([0, 39, 40, 69, 70, 89, 90, 100, rng.randint(0, 100)]),
                        lik=rng.randint(0, 1000))
            r = w.advise(aid, day=day, **args)
            exp = m.advise(aid, args["pkg"], args["ranges"], args["sev"], args["lik"], day)
            sameresp(r, exp)
        if m.advs and rng.random() < 0.25:
            aid = rng.choice(sorted(m.advs))
            sameresp(w.flag(aid, day), m.flag(aid, day))
        if rng.random() < 0.15:
            dep = rng.choice(sorted(m.deps))
            fields = {}
            if rng.random() < 0.6:
                fields["criticality"] = rng.randint(1, 5)
            if rng.random() < 0.6 or not fields:
                fields["windows"] = rng.sample(range(7), rng.randint(1, 7))
            r = w.change(dep, day, **fields)
            sameresp(r, m.change(dep, day, **fields))
            assert norm(r.json()) == {"deployment": m.deployment(dep)}
        # scans: some deployments report random (released) packages, sometimes an unreleased one
        for dep in rng.sample(sorted(m.deps), rng.randint(0, 4)):
            pool = [(p, v) for p, vs in m.releases.items() for v in vs]
            chosen = {}
            for p, v in rng.sample(pool, min(len(pool), rng.randint(0, 4))):
                chosen[p] = v
            pk = [{"package": p, "version": v} for p, v in chosen.items()]
            rng.shuffle(pk)
            if rng.random() < 0.05:
                pk.append({"package": "nonexistent", "version": "9.9.9"})
            r = w.scan(dep, pk, day)
            before = m.deployment(dep)
            exp = m.scan(dep, pk, day)
            sameresp(r, exp)
            if exp[0] == 200:
                assert norm(r.json()) == {"deployment": m.deployment(dep)}, ctx
            else:
                assert norm(w.ops.get(f"/deployments/{dep}").json()) == {"deployment": before}
        compare(w, m, rng, ctx)
        # a plan most days
        if rng.random() < 0.7:
            slots = rng.choice([0, 1, 2, 3, 5, 10, 1000])
            exp = m.plan_state(day, slots)
            r = w.plan(day, slots)
            sameresp(r, exp)
            if exp[0] == 201:
                plan = r.json()["plan"]
                assert set(plan) == {"day", "slots", "upgrades"} and plan["day"] == day and plan["slots"] == slots
                for u in plan["upgrades"]:
                    assert set(u) == {"deployment_id", "package", "version"}
                bad = m.check_plan(day, slots, plan["upgrades"])
                assert not bad, (ctx, bad, plan)
                plan_sizes.append(len(plan["upgrades"]))
                m.commit_plan(day)
                # a plan changes nothing a deployment runs
                compare(w, m, rng, ctx + " after-plan")
                # teams carry it out; scanner reports the result
                for u in plan["upgrades"]:
                    d = m.deps[u["deployment_id"]]
                    pk = dict(d["packages"]); pk[u["package"]] = u["version"]
                    lst = [{"package": p, "version": v} for p, v in pk.items()]
                    r = w.scan(u["deployment_id"], lst, day)
                    sameresp(r, m.scan(u["deployment_id"], lst, day))
                compare(w, m, rng, ctx + " after-scan")
            else:
                assert w.ops.get("/exposures").status_code == 200
    # the world exercised something
    assert m.advs and m.releases
    print(f"seed {seed}: advisories={len(m.advs)} plans={len(plan_sizes)} upgrades={sum(plan_sizes)}")


def test_reopen_is_a_new_exposure():
    w = World(); m = Model(w.body)
    for v in ("1.0.0", "1.2.0"):
        w.release("libz", v, 0)
    w.advise("A1", day=0, ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}], sev=95)
    w.scan("d1", {"libz": "1.0.0"}, day=1)
    e = w.exposures().json()["exposures"]
    assert [(x["opened_day"], x["fix_by"]) for x in e] == [(1, 8)]
    w.scan("d1", {"libz": "1.2.0"}, day=4)
    assert w.exposures().json()["exposures"] == []
    w.scan("d1", {"libz": "1.0.0"}, day=6)
    e = w.exposures().json()["exposures"]
    assert [(x["opened_day"], x["fix_by"]) for x in e] == [(6, 13)]
    # staying inside the range at a different version keeps the exposure but reports the new version
    w.release("libz", "1.1.0", 6)
    w.scan("d1", {"libz": "1.1.0"}, day=7)
    e = w.exposures().json()["exposures"]
    assert [(x["version"], x["opened_day"], x["fix_by"]) for x in e] == [("1.1.0", 6, 13)]
    # an identical re-scan changes nothing
    w.scan("d1", {"libz": "1.1.0"}, day=8)
    assert w.exposures().json()["exposures"] == e
    # a scan that stops running the package closes it, and an empty scan closes everything
    w.scan("d1", [], day=9)
    assert w.exposures().json()["exposures"] == []
    assert w.ops.get("/deployments/d1").json()["deployment"]["packages"] == []


def test_advisory_publication_opens_with_publication_day_and_change_does_not_move_fix_by():
    w = World()
    w.release("libz", "1.0.0", 0)
    w.scan("d1", {"libz": "1.0.0"}, day=2)
    w.advise("A1", day=5, ranges=[{"introduced": None, "fixed": None}], sev=40)
    e = w.exposures().json()["exposures"][0]
    assert (e["opened_day"], e["fix_by"], e["overdue"]) == (5, 95, False)
    s = w.summary(); assert s["risk"] == 3 * 40 and s["day"] == 5
    w.change("d1", day=50, criticality=5)
    e = w.exposures().json()["exposures"][0]
    assert e["fix_by"] == 95
    assert w.summary()["risk"] == 5 * 40
    w.flag("A1", day=96)
    s = w.summary()
    assert s == {"day": 96, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 5 * 40 * 10 * 5}
    assert w.exposures().json()["exposures"][0]["overdue"] is True
    # day == fix_by is not overdue
    w2 = World(); w2.release("libz", "1.0.0", 0); w2.scan("d1", {"libz": "1.0.0"}, 0)
    w2.advise("A1", day=0, ranges=[{"introduced": None, "fixed": None}], sev=90)
    w2.release("libz", "1.0.1", 7)
    assert w2.exposures().json()["exposures"][0]["overdue"] is False and w2.summary()["overdue"] == 0
    w2.release("libz", "1.0.2", 8)
    assert w2.exposures().json()["exposures"][0]["overdue"] is True and w2.summary()["overdue"] == 1


def test_exposure_ordering_is_string_order_and_pagination_edges():
    deps = [{"deployment_id": i, "team_id": "t1", "criticality": 1, "windows": [0]}
            for i in ("d10", "d2", "d1", "D1", "d-1", "d_1", "d.1")]
    w = World(default_reset(deps))
    w.release("libz", "1.0.0", 0)
    for a in ("B", "a", "A10", "A2", "A-", "A_"):
        w.advise(a, day=0, ranges=[{"introduced": None, "fixed": None}])
    for d in deps:
        w.scan(d["deployment_id"], {"libz": "1.0.0"}, 0)
    want = sorted((d["deployment_id"], a) for d in deps for a in ("B", "a", "A10", "A2", "A-", "A_"))
    got = [(e["deployment_id"], e["advisory_id"]) for e in w.all_exposures(page=500)]
    assert got == want
    assert [(e["deployment_id"], e["advisory_id"]) for e in w.all_exposures(page=1)] == want
    r = w.exposures(limit=500).json(); assert r["has_more"] is False and len(r["exposures"]) == len(want)
    r = w.exposures(limit=len(want)).json(); assert r["has_more"] is False
    r = w.exposures(limit=len(want) - 1).json(); assert r["has_more"] is True
    assert len(w.exposures().json()["exposures"]) == len(want)
    # after: exclusive, works for a non-existing position
    dd, aa = want[10]
    r = w.exposures(after=f"{dd}/{aa}", limit=500).json()
    assert [(e["deployment_id"], e["advisory_id"]) for e in r["exposures"]] == want[11:]
    r = w.exposures(after="d1/zzzz", limit=500).json()
    assert [(e["deployment_id"], e["advisory_id"]) for e in r["exposures"]] == [x for x in want if x > ("d1", "zzzz")]
    assert w.exposures(after="zzz/a", limit=500).json() == {"exposures": [], "has_more": False}
    for bad in ({"limit": 0}, {"limit": 501}, {"limit": -1}, {"limit": "x"}, {"limit": ""}, {"limit": 1.5},
                {"after": "d1"}, {"after": "d1/"}, {"after": "/A"}, {"after": "d1/A/B"}, {"after": ""},
                {"after": "bad id/A"}, {"after": "d1/" + "a" * 65}):
        expect(w.exposures(**bad), 422, "validation_failed")
    expect(w.exposures(limit=500), 200)
    expect(w.exposures(limit=1), 200)
    # empty fleet page
    w2 = World()
    assert w2.exposures().json() == {"exposures": [], "has_more": False}


def test_scan_sorting_and_atomic_failure():
    w = World()
    for p in ("libz", "lib-z", "lib0", "liba"):
        w.release(p, "1.0.0", 0)
    r = w.scan("d1", [{"package": p, "version": "1.0.0"} for p in ("libz", "liba", "lib0", "lib-z")], day=3)
    assert [p["package"] for p in r.json()["deployment"]["packages"]] == ["lib-z", "lib0", "liba", "libz"]
    assert r.json()["deployment"]["last_scan_day"] == 3
    assert w.ops.get("/deployments/d2").json()["deployment"]["last_scan_day"] is None
    before = w.ops.get("/deployments/d1").json()
    expect(w.scan("d1", [{"package": "libz", "version": "1.0.0"}, {"package": "libz", "version": "2.0.0"}], 4), 422)
    expect(w.scan("d1", [{"package": "libz", "version": "1.0.0"}, {"package": "nope", "version": "1.0.0"}], 4), 409, "unknown_release")
    assert w.ops.get("/deployments/d1").json() == before
    assert w.summary()["day"] == 3
    assert w.scan("d1", [], 4).json()["deployment"]["packages"] == []


def test_rule4_slots_and_one_per_pair():
    w = World()
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        w.release("libz", v, 0)
    w.advise("A1", day=0, ranges=[{"introduced": "1.0.0", "fixed": "1.3.0"}], sev=50)
    w.advise("A2", day=0, ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}], sev=60)
    w.scan("d3", {"libz": "1.0.0"}, 0); w.scan("d1", {"libz": "1.0.0"}, 0)
    # d2 is not in window on day 0
    w.scan("d2", {"libz": "1.0.0"}, 0)
    p = w.plan(0, 10).json()["plan"]
    ups = sorted((u["deployment_id"], u["package"], u["version"]) for u in p["upgrades"])
    assert [u[:2] for u in ups] == [("d1", "libz"), ("d3", "libz")]    # one per pair, d2 excluded
    assert all(u[2] in ("1.1.0", "1.2.0", "1.3.0") for u in ups)
    assert w.plan(1, 0).json()["plan"]["upgrades"] == []
