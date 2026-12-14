"""Own quarter simulator for R14: a seeded 180-day world, played against the reference model with the
spec §14 starting policy (baseline) or against a live service (whose plans are verified for legality).
Loss = sum over days of the weights of the exposures that hold once that day's plan is carried out."""
from __future__ import annotations

import random

from lib import *
from refmodel import Model, vt, inside


def make_quarter(seed, ndep=60, npkg=25, days=180, slots=5):
    rng = random.Random(seed)
    pk = [f"p{i:02d}" for i in range(npkg)]
    teams = [f"t{i}" for i in range(1, 4)]
    deps = [{"deployment_id": f"d{i:03d}", "team_id": teams[i % 3], "criticality": rng.randint(1, 5),
             "windows": sorted(rng.sample(range(7), rng.randint(1, 3)))} for i in range(ndep)]
    reset = default_reset(deps, teams=teams)
    vers = {p: [] for p in pk}
    ev = []
    n_adv = 0
    adv_ids = []
    for d in range(days):
        day = {"releases": [], "advisories": [], "exploited": [], "deploys": [], "slots": slots}
        for p in pk:
            if d == 0 or rng.random() < 0.06:
                last = vers[p][-1] if vers[p] else (1, 0, 0)
                nv = (last[0], last[1] + 1, 0) if vers[p] else last
                if vers[p] and rng.random() < 0.3:
                    nv = (last[0], last[1], last[2] + 1)
                vers[p].append(nv)
                day["releases"].append({"package": p, "version": ".".join(map(str, nv))})
        for _ in range(rng.choice([0, 0, 1, 1, 2])):
            if d == 0:
                break
            p = rng.choice(pk)
            vs = vers[p]
            lo = rng.choice(vs[: max(1, len(vs) // 2)]) if rng.random() < 0.9 else None
            later = [v for v in vs if lo is None or v > lo]
            hi = rng.choice(later) if later and rng.random() < 0.8 else None
            n_adv += 1
            aid = f"A{n_adv:04d}"
            adv_ids.append(aid)
            day["advisories"].append({"advisory_id": aid, "package": p, "severity": rng.choice([20, 45, 60, 75, 85, 92, 100]),
                                      "likelihood": rng.randint(0, 1000),
                                      "ranges": [{"introduced": ".".join(map(str, lo)) if lo else None,
                                                  "fixed": ".".join(map(str, hi)) if hi else None}]})
        if adv_ids and rng.random() < 0.15:
            day["exploited"].append(rng.choice(adv_ids))
        for dd in rng.sample([x["deployment_id"] for x in deps], 3):
            day["deploys"].append({"deployment_id": dd, "package": rng.choice(pk)})
        ev.append(day)
    initial = {}
    for x in deps:
        init = {}
        for p in rng.sample(pk, rng.randint(4, 12)):
            init[p] = ".".join(map(str, vers[p][0]))
        initial[x["deployment_id"]] = init
    return {"reset": reset, "events": ev, "initial": initial}


def baseline_plan(m, day, slots):
    rows = []
    for (dep, aid) in m.expo:
        d = m.deps[dep]
        if day % 7 not in d["windows"]:
            continue
        a = m.advs[aid]
        cur = d["packages"][a["package"]]
        newer = \
            [x for _, x in sorted((vt(v), v) for v in m.releases[a["package"]] if vt(v) > vt(cur) and not inside(v, a["ranges"]))]
        if not newer:
            continue
        rows.append((-m.weight(dep, aid, day), dep, aid, newer[0]))
    rows.sort()
    ups, seen = [], set()
    for _, dep, aid, v in rows:
        if len(ups) >= slots:
            break
        pkg = m.advs[aid]["package"]
        if (dep, pkg) in seen:
            continue
        seen.add((dep, pkg))
        ups.append({"deployment_id": dep, "package": pkg, "version": v})
    return ups


def play(q, service=None, check=True):
    """Returns (loss, per_day_risk). service=None plays the §14 policy on the model."""
    w = World(q["reset"]) if service else None
    m = Model(q["reset"])
    loss = 0
    rows = []
    plan_ms = []
    import time

    def both_release(p, v, d):
        if w:
            r = w.release(p, v, d); assert r.status_code == 201, r.text
        m.release(p, v, d)

    def both_scan(dep, pk, d):
        lst = [{"package": p, "version": v} for p, v in sorted(pk.items())]
        if w:
            r = w.scan(dep, lst, d); assert r.status_code == 200, r.text
        m.scan(dep, lst, d)

    for d, ev in enumerate(q["events"]):
        for r in ev["releases"]:
            both_release(r["package"], r["version"], d)
        if d == 0:
            for dep, run in q["initial"].items():
                both_scan(dep, run, 0)
        for a in ev["advisories"]:
            if w:
                r = w.advise(a["advisory_id"], a["package"], a["ranges"], a["severity"], a["likelihood"], d)
                assert r.status_code == 201, r.text
            m.advise(a["advisory_id"], a["package"], a["ranges"], a["severity"], a["likelihood"], d)
        for aid in ev["exploited"]:
            if m.advs[aid]["exploited_day"] is None:
                if w:
                    assert w.flag(aid, d).status_code == 200
                m.flag(aid, d)
        for dp in ev["deploys"]:
            dep, p = dp["deployment_id"], dp["package"]
            run = dict(m.deps[dep]["packages"])
            if p in run and p in m.releases:
                latest = [x for _, x in sorted((vt(v), v) for v in m.releases[p])][-1]
                if vt(latest) > vt(run[p]):
                    run[p] = latest
                    both_scan(dep, run, d)
        slots = ev["slots"]
        if w:
            t = time.monotonic()
            r = w.plan(d, slots)
            plan_ms.append((time.monotonic() - t) * 1000)
            assert r.status_code == 201, r.text
            ups = r.json()["plan"]["upgrades"]
            if check:
                bad = m.check_plan(d, slots, ups)
                assert not bad, (d, bad)
        else:
            ups = baseline_plan(m, d, slots)
            assert not m.check_plan(d, slots, ups), "baseline illegal?"
        m.commit_plan(d)
        by = {}
        for u in ups:
            by.setdefault(u["deployment_id"], dict(m.deps[u["deployment_id"]]["packages"]))[u["package"]] = u["version"]
        for dep, run in by.items():
            both_scan(dep, run, d)
        day_loss = 0
        for (dd, aa) in m.expo:
            wt = m.weight(dd, aa, d)
            day_loss += wt
            rows.append((wt, m.advs[aa]["package"], m.expo[(dd, aa)]["version"], aa))
        if w:
            s = w.summary()
            assert s["risk"] == day_loss and s["day"] == d, (d, s, day_loss)
        loss += day_loss
    # split: closable = some version released by the end of the quarter, newer than what was running and
    # outside every range of the advisory, exists; unclosable = none ever does
    closable = 0
    for wt, pkg, ver, aid in rows:
        rg = m.advs[aid]["ranges"]
        if any(vt(v) > vt(ver) and not inside(v, rg) for v in m.releases.get(pkg, ())):
            closable += wt
    play.split = {"closable": closable, "unclosable": loss - closable}
    return loss, plan_ms
