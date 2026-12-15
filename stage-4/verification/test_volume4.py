"""R12 at stage-4 volume: stage-3's 180-day profile plus late scans (8% of scans), amendments, withdrawals, flags with
`since`, acceptances, and `known` reads at random (as_of, known); 50 in flight; kill -9 with history incl. known views.
Every request must stay under 1 s (set LAT_SOFT=1 to record violations instead of failing)."""
import json
import os
import random
import threading
import time

import httpx
import pytest

from lib3 import *
from lib4 import amend, withdraw
from test_volume2 import big, vtext, timed, pct, LAT, LOCK, VIOL
from test_volume3 import load3, read_all, rss_mb, rq_for

pytestmark = pytest.mark.heavy
OUT = os.environ.get("VOL_OUT", "/tmp/vb")


def history4(http, rng, body, pk, nver, days=180, slots=40, late=0.08):
    scan, ops, feed = Caller(SCAN, http), Caller(OPS, http), Caller(FEED, http)
    deps = [d["deployment_id"] for d in body["deployments"]]
    n_adv, advs, flagged, gone = 600, [f"ADV-{i:04d}" for i in range(600)], set(), set()
    teams = {d["deployment_id"]: d["team_id"] for d in body["deployments"]}
    tcall = {t["team_id"]: Caller(t["token"], http) for t in body["teams"]}
    for day in range(1, days + 1):
        for dep in rng.sample(deps, 8):
            run = [{"ecosystem": e, "package": p, "version": vtext(e, rng.randrange(min(20, nver)))} for e, p in rng.sample(pk, 30)]
            d = day if rng.random() > late or day < 3 else rng.randint(max(0, day - 14), day)
            r = timed("scan-late" if d < day else "scan", lambda: scan.post(f"/deployments/{dep}/scans", {"day": d, "packages": run}))
            assert r.status_code == 200, r.text
        if rng.random() < .2:
            n_adv += 1
            eco, p = rng.choice(pk)
            lo, hi = sorted(rng.sample(range(nver), 2))
            r = timed("advisory", lambda: feed.post("/advisories", {"advisory_id": f"ADV-{n_adv:04d}", "package": p, "ecosystem": eco,
                      "severity": rng.randint(0, 100), "likelihood": 5, "day": day,
                      "ranges": [{"introduced": vtext(eco, lo), "fixed": vtext(eco, hi)}]}))
            assert r.status_code == 201, r.text
            advs.append(f"ADV-{n_adv:04d}")
        if rng.random() < .1:
            r = timed("change", lambda: ops.post(f"/deployments/{rng.choice(deps)}/changes", {"day": day, "criticality": rng.randint(1, 5)}))
            assert r.status_code == 200, r.text
        if rng.random() < .3:
            aid = rng.choice(advs)
            if aid not in gone:
                if rng.random() < .15:
                    r = timed("withdrawal", lambda: withdraw(w_(ops, feed), aid, day))
                    gone.add(aid)
                else:
                    lo, hi = sorted(rng.sample(range(nver), 2))
                    kw = {"ranges": [{"introduced": vtext("plain", lo), "fixed": vtext("plain", hi)}]} if False else {"sev": rng.randint(0, 100)}
                    r = timed("amendment", lambda: feed.post(f"/advisories/{aid}/amendments", {"day": day, "severity": kw["sev"]}))
                assert r.status_code == 200, r.text
        if rng.random() < .1:
            aid = rng.choice(advs)
            if aid not in gone and aid not in flagged:
                r = timed("flag", lambda: feed.post(f"/advisories/{aid}/exploited", {"day": day, "since": day}))
                assert r.status_code in (200, 409), r.text
                flagged.add(aid)
        if rng.random() < .5:                         # accept a few open exposures
            ex = timed("exposures-page", lambda: ops.get("/exposures", params={"limit": 20})).json()["exposures"]
            for e in rng.sample(ex, min(3, len(ex))):
                r = timed("acceptance", lambda: tcall[teams[e["deployment_id"]]].post(
                    "/acceptances", {"deployment_id": e["deployment_id"], "advisory_id": e["advisory_id"],
                                     "until": day + rng.randint(0, 40), "day": day}))
                assert r.status_code in (201, 409), r.text
        r = timed("plan", lambda: ops.post("/plans", {"day": day, "slots": slots}), float(os.environ.get("PLAN_LIMIT", "1.0")))
        assert r.status_code == 201, r.text
        by = {}
        for u in r.json()["plan"]["upgrades"]:
            by.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
        for dep, ups in by.items():
            cur = {(p["ecosystem"], p["package"]): p["version"] for p in ops.get(f"/deployments/{dep}").json()["deployment"]["packages"]}
            cur.update(ups)
            if rng.random() < 0.1:                  # a failed upgrade: the scan reports what ran before (no change)
                continue
            r = timed("scan", lambda: scan.post(f"/deployments/{dep}/scans", {"day": day, "packages": [
                {"ecosystem": e, "package": p, "version": v} for (e, p), v in cur.items()]}))
            assert r.status_code == 200, r.text


class w_:                                           # tiny adapter: lib4.withdraw wants an object with .feed
    def __init__(self, ops, feed):
        self.ops, self.feed = ops, feed


def test_full_volume_with_known_reads():
    rng, body = big(31)
    http = httpx.Client(base_url=BASE, timeout=float(os.environ.get("HTTP_TIMEOUT", "12")))
    pk = load3(http, rng, body)
    ops = Caller(OPS, http)
    m0 = rss_mb()
    history4(http, rng, body, pk, 30, days=int(os.environ.get("HIST_DAYS", "180")))
    m1 = rss_mb()
    hi = ops.get("/summary").json()["day"]
    assert read_all(ops, {"as_of": hi, "known": hi}) == read_all(ops, {})
    for _ in range(40):
        a = rng.randint(0, hi)
        k = rng.randint(a, hi)
        sa = timed("known-summary", lambda: ops.get("/summary", params={"as_of": a, "known": k})).json()
        assert sa["day"] == a
        ex = read_all(ops, {"as_of": a, "known": k})
        assert len(ex) == sa["open_exposures"], (a, k)
        timed("known-exposures-100", lambda: ops.get("/exposures", params={"as_of": a, "known": k, "limit": 100}))
        # known = highest equals plain as_of
        assert timed("as_of-summary", lambda: ops.get("/summary", params={"as_of": a})).json() == \
            ops.get("/summary", params={"as_of": a, "known": hi}).json()
    timed("known-0-0", lambda: ops.get("/exposures", params={"as_of": 0, "known": 0, "limit": 500}))
    timed("known-0-hi", lambda: ops.get("/exposures", params={"as_of": 0, "known": hi, "limit": 500}))
    timed("known-hi-hi", lambda: ops.get("/exposures", params={"as_of": hi, "known": hi, "limit": 500}))
    m2 = rss_mb()
    exp = timed("export", lambda: http.get("/_test/export"), 10.0)
    out = {l: pct(l) for l in sorted({l for l, _ in LAT})}
    out["violations_over_limit"] = VIOL
    out["rss_mb"] = {"after_load": m0, "after_180_days": m1, "after_reads": m2, "export_bytes": len(exp.content)}
    print("LATENCY_MS", json.dumps(out))
    os.makedirs(OUT, exist_ok=True)
    open(f"{OUT}/latency-volume4.json", "w").write(json.dumps(out, indent=1))
    if m2:
        assert m2 < 2500, f"RSS {m2} MiB"


def test_burst_50_with_late_scans_known_and_amendments():
    rng, body = big(32)
    http = httpx.Client(base_url=BASE, timeout=float(os.environ.get("HTTP_TIMEOUT", "12")))
    pk = load3(http, rng, body, nver=12)
    history4(http, rng, body, pk, 12, days=30, slots=20)
    hi = Caller(OPS, http).get("/summary").json()["day"]
    stop = time.monotonic() + float(os.environ.get("BURST_SECONDS", "20"))
    errs, counts = [], [0]

    def worker(i):
        h = httpx.Client(base_url=BASE, timeout=5.0)
        r = random.Random(200 + i)
        scan, ops, feed = Caller(SCAN, h), Caller(OPS, h), Caller(FEED, h)
        n = 0
        while time.monotonic() < stop:
            n += 1
            try:
                k = r.random() * (0.62 if os.environ.get("BURST_READ_ONLY") else 1.0)     # reads are k < .62
                dep = f"dep{r.randrange(300):03d}"
                a = r.randint(0, hi)
                kn = r.randint(a, hi)
                if k < .12:
                    res = timed("b-summary", lambda: ops.get("/summary"))
                elif k < .25:
                    res = timed("b-exposures", lambda: ops.get("/exposures", params={"limit": 100}))
                elif k < .4:
                    res = timed("b-known-summary", lambda: ops.get("/summary", params={"as_of": a, "known": kn}))
                elif k < .55:
                    res = timed("b-known-exposures", lambda: ops.get("/exposures", params={"limit": 100, "as_of": a, "known": kn}))
                elif k < .62:
                    res = timed("b-as_of-deployment", lambda: ops.get(f"/deployments/{dep}", params={"as_of": a}))
                elif k < .8:
                    run = [{"ecosystem": e, "package": p, "version": vtext(e, r.randrange(10))} for e, p in r.sample(pk, 30)]
                    d = hi if r.random() < .6 else r.randint(max(0, hi - 14), hi)
                    res = timed("b-scan", lambda: scan.post(f"/deployments/{dep}/scans", {"day": d, "packages": run}))
                elif k < .9:
                    aid = f"ADV-{r.randrange(600):04d}"
                    res = timed("b-amend", lambda: feed.post(f"/advisories/{aid}/amendments", {"day": hi, "severity": r.randint(0, 100)}))
                else:
                    e, p = r.choice(pk)
                    res = timed("b-release", lambda: feed.post("/releases", {"ecosystem": e, "package": p, "version": vtext(e, r.randrange(12, 40)),
                                "day": hi, "requires": rq_for(r, e, p, pk, 12)}))
                if res.status_code >= 500:
                    errs.append((res.status_code, res.text[:100]))
            except AssertionError as ex:
                errs.append(str(ex))
            except httpx.HTTPError as ex:
                errs.append(repr(ex))
        with LOCK:
            counts[0] += n

    ts = [threading.Thread(target=worker, args=(i,)) for i in range(50)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    out = {l: pct(l) for l in sorted({l for l, _ in LAT if l.startswith("b-")})}
    print("BURST", counts[0], json.dumps(out), "rss", rss_mb())
    os.makedirs(OUT, exist_ok=True)
    open(f"{OUT}/latency-burst4.json", "w").write(json.dumps({"requests": counts[0], "rss_mb": rss_mb(), **out}, indent=1))
    assert not errs, errs[:5]


def test_kill9_with_history_amendments_acceptances_and_known_views(restart):
    rng, body = big(33)
    http = httpx.Client(base_url=BASE, timeout=float(os.environ.get("HTTP_TIMEOUT", "12")))
    pk = load3(http, rng, body, nver=8)
    history4(http, rng, body, pk, 8, days=25, slots=20)
    ops, feed = Caller(OPS, http), Caller(FEED, http)
    hi = ops.get("/summary").json()["day"]
    pl = timed("plan", lambda: ops.post("/plans", {"day": hi + 1, "slots": 20}, k="pk-v4"))
    assert pl.status_code == 201
    am = feed.post("/advisories/ADV-0001/amendments", {"day": hi + 1, "severity": 77}, k="am-v4")
    assert am.status_code in (200, 409)
    pairs = [(hi // 2, hi), (hi // 2, hi + 1), (0, hi), (hi, hi + 1), (3, 5)]
    days = [0, 1, hi // 2, hi, hi + 1]

    def view(c):
        return [(c.get("/summary", params={"as_of": a}).json(), c.get("/exposures", params={"as_of": a, "limit": 500}).json(),
                 c.get("/deployments/dep001", params={"as_of": a}).json()) for a in days] + \
               [(c.get("/summary", params={"as_of": a, "known": k}).json(), c.get("/exposures", params={"as_of": a, "known": k, "limit": 500}).json())
                for a, k in pairs] + [c.get("/advisories/ADV-0001").json()]
    before = (view(ops), ops.get("/summary").json())
    restart()
    ops2 = Caller(OPS, httpx.Client(base_url=BASE, timeout=12.0))
    assert (view(ops2), ops2.get("/summary").json()) == before, "views changed across kill -9"
    again = Caller(OPS, ops2.http).post("/plans", {"day": hi + 1, "slots": 20}, k="pk-v4")
    assert (again.status_code, again.json()) == (pl.status_code, pl.json())
    again = Caller(FEED, ops2.http).post("/advisories/ADV-0001/amendments", {"day": hi + 1, "severity": 77}, k="am-v4")
    assert (again.status_code, again.json()) == (am.status_code, am.json())
    # export/import round trip keeps every view
    doc = ops2.http.get("/_test/export").json()
    assert ops2.http.post("/_test/import", json=doc).status_code == 204
    assert (view(ops2), ops2.get("/summary").json()) == before
