"""R4/R5/R6/R7 (stage 4): random histories replayed against the independent reference model (refmodel4).

Each step sends a request (a mix of valid ones and single deliberate faults), compares status+code with the model,
and every few steps compares /exposures, /summary and /deployments (now, as_of, known) with the model's replay.
"""
import os
import random

import pytest

from lib4 import *
import refmodel4 as rm

PKGS = ("libz", "libq")
VERS = ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "2.0.0"]
DEPS = ("d1", "d2", "d3")


def rand_ranges(rng):
    out = []
    for _ in range(rng.choice((1, 1, 2))):
        lo = rng.choice([None] + VERS[:4])
        hi = rng.choice([None] + VERS[1:])
        if lo is not None and hi is not None and rm.v(lo) >= rm.v(hi):
            lo, hi = None, hi
        out.append({"introduced": lo, "fixed": hi})
    return out


def check_views(w, m, rng, ctx):
    hi = m.highest
    for caller, tid in ((w.ops, None), (w.teams["t1"], "t1"), (w.teams["t2"], "t2")):
        cases = [{}]
        a = rng.randint(0, hi)
        cases.append({"as_of": a})
        k = rng.randint(a, hi)
        cases.append({"as_of": a, "known": k})
        cases.append({"as_of": 0, "known": rng.randint(0, hi)})
        for p in cases:
            want = m.public_rows(p.get("as_of"), p.get("known"))
            if tid:
                want = [r for r in want if m.team_of[r["deployment_id"]] == tid]
            got = []
            after = None
            while True:
                q = dict(p, limit=3)
                if after:
                    q["after"] = after
                r = caller.get("/exposures", params=q)
                assert r.status_code == 200, (ctx, p, r.text)
                j = r.json()
                got += j["exposures"]
                if not j["has_more"]:
                    break
                after = f"{got[-1]['deployment_id']}/{got[-1]['advisory_id']}"
            assert got == want, (ctx, p)
    for p in ({}, {"as_of": rng.randint(0, hi)}):
        a = p.get("as_of")
        assert w.summary_(p) == m.summary(a), (ctx, p)
    a = rng.randint(0, hi)
    k = rng.randint(a, hi)
    assert w.summary_({"as_of": a, "known": k}) == m.summary(a, k), (ctx, a, k)
    for dep in DEPS:
        for p in ({}, {"as_of": rng.randint(0, hi)}):
            r = w.ops.get(f"/deployments/{dep}", params=p or None)
            assert r.status_code == 200, (ctx, r.text)
            assert r.json()["deployment"] == m.deployment(dep, p.get("as_of")), (ctx, dep, p)


def _summary(self, p):
    r = self.ops.get("/summary", params=p or None)
    assert r.status_code == 200, r.text
    return r.json()


World.summary_ = _summary


def check_all_days(w, m, ctx):
    """read every past day's plain as_of view (warms any per-day memo), then the model must still agree after later writes"""
    for a in range(0, m.highest + 1):
        want = m.public_rows(a)
        r = w.ops.get("/exposures", params={"as_of": a, "limit": 500})
        assert r.status_code == 200, (ctx, a, r.text)
        assert r.json()["exposures"] == want[:500], (ctx, "as_of", a)
        assert w.summary_({"as_of": a}) == m.summary(a), (ctx, "summary as_of", a)


def run(seed, steps=70, late_share=0.25, restart=None):
    rng = random.Random(seed)
    w = World()
    m = rm.Model(w.body)
    ctx = lambda s, what: f"seed={seed} step={s} {what}"      # noqa: E731
    for p in PKGS:
        for ver in VERS:
            expect(w.release(p, ver, 0), 201)
            assert m.release(p, ver, 0) == (201, None)
    adv_ids = []
    day = 0

    def check(resp, want, what, s):
        assert (resp.status_code, None if resp.status_code < 300 else code(resp)) == want, (ctx(s, what), resp.text[:200])

    for s in range(steps):
        if rng.random() < 0.55:
            day = max(day, m.highest) + rng.choice((0, 0, 1, 1, 2, 4))
        kind = rng.choices(["scan", "advise", "amend", "withdraw", "flag", "accept", "change", "release", "stale", "reimport", "kill"],
                           [30, 12, 12, 5, 8, 15, 9, 3, 4, 2 if os.environ.get("NO_REIMPORT") is None else 0, 4 if restart else 0])[0]
        hi = m.highest
        if kind == "scan":
            d = day
            if rng.random() < late_share and hi > 0:
                d = rng.randint(max(0, hi - 16), hi)                      # may fall outside the window
            dep = rng.choice(DEPS)
            pk = {p: rng.choice(VERS) for p in PKGS if rng.random() < 0.8}
            if rng.random() < 0.05:
                pk["libz"] = "9.9.9"
            r = w.scan(dep, pk, d)
            want = m.scan(dep, pk, d)
            check(r, want, "scan", s)
        elif kind == "advise":
            aid = f"A{len(adv_ids) + 1}" if rng.random() < 0.95 or not adv_ids else rng.choice(adv_ids)
            pkg, rg, sev = rng.choice(PKGS), rand_ranges(rng), rng.choice((5, 39, 40, 69, 70, 89, 90, 100, 50))
            r = w.advise(aid, pkg=pkg, ranges=rg, sev=sev, day=day)
            want = m.advise(aid, pkg, rg, sev, day)
            check(r, want, "advise", s)
            if want[0] == 201:
                adv_ids.append(aid)
        elif kind == "amend" and adv_ids:
            aid = rng.choice(adv_ids)
            rg = rand_ranges(rng) if rng.random() < 0.6 else None
            sev = rng.choice((0, 39, 40, 69, 70, 89, 90, 100, 55)) if (rg is None or rng.random() < 0.5) else None
            r = amend(w, aid, day, ranges=... if rg is None else rg, sev=... if sev is None else sev)
            want = m.amend(aid, day, rg, sev)
            check(r, want, "amend", s)
        elif kind == "withdraw" and adv_ids:
            aid = rng.choice(adv_ids)
            r = withdraw(w, aid, day)
            check(r, m.withdraw(aid, day), "withdraw", s)
        elif kind == "flag" and adv_ids:
            aid = rng.choice(adv_ids)
            a = m.advs[aid]
            since = None
            if rng.random() < 0.6:
                since = rng.randint(0, day)
                if a["flagged"] and since < a["published"]:
                    since = None                    # avoid the unspecified already_exploited/before_publication order
            if since is None:
                r = w.flag(aid, day)
            else:
                r = flag_since(w, aid, day, since)
            check(r, m.flag(aid, day, since), "flag", s)
        elif kind == "accept":
            holding = sorted(m.holding_now())
            if holding and rng.random() < 0.8:
                dep, aid = rng.choice(holding)
            else:
                dep, aid = rng.choice(DEPS), rng.choice(adv_ids or ["A1"])
            until = day + rng.choice((0, 1, 3, 10, 40))
            c = rng.choice((w.ops, w.teams[m.team_of[dep]]))
            r = accept(w, dep, aid, until, day, caller=c)
            check(r, m.accept(dep, aid, until, day), "accept", s)
        elif kind == "change":
            dep = rng.choice(DEPS)
            crit = rng.randint(1, 5) if rng.random() < 0.6 else None
            wins = sorted(rng.sample(range(7), rng.randint(1, 4))) if (crit is None or rng.random() < 0.4) else None
            fields = {**({"criticality": crit} if crit is not None else {}), **({"windows": wins} if wins is not None else {})}
            r = w.change(dep, day, **fields)
            check(r, m.change(dep, day, crit, wins), "change", s)
        elif kind == "reimport":
            doc = w.http.get("/_test/export").json()
            r = w.http.post("/_test/import", json=doc)
            assert r.status_code == 204, (ctx(s, "reimport"), r.text[:200])
            check_views(w, m, rng, ctx(s, "views after reimport"))
        elif kind == "kill":
            restart()                      # SIGKILL and restart: every view must be identical afterwards
            check_views(w, m, rng, ctx(s, "views after kill -9"))
            check_all_days(w, m, ctx(s, "all days after kill -9"))
        elif kind == "release":
            pkg, ver = rng.choice(PKGS), f"3.{rng.randint(0, 5)}.0"
            r = w.release(pkg, ver, day)
            check(r, m.release(pkg, ver, day), "release", s)
        elif kind == "stale" and m.highest > 0:
            d = rng.randint(0, m.highest - 1)
            r = w.release("pad", f"{s}.0.0", d)
            check(r, m.release("pad", f"{s}.0.0", d), "stale", s)
        if s % 5 == 4:
            check_views(w, m, rng, ctx(s, "views"))
        if s % int(os.environ.get("WATCH_EVERY", "1")) == 0:
            check_all_days(w, m, ctx(s, "all days"))
    check_views(w, m, rng, ctx(steps, "final"))
    return w, m


@pytest.mark.parametrize("seed", range(1, 13 + int(os.environ.get("EXTRA_SEEDS", "0"))))
def test_random_history_matches_reference_model(seed):
    run(seed)


@pytest.mark.parametrize("seed", range(101, 109 + int(os.environ.get("EXTRA_KILL_SEEDS", "0"))))
def test_random_history_with_kill9_restarts(seed, restart):
    """the same random histories, with kill -9 and restart at random points"""
    run(seed, steps=90, restart=restart)
