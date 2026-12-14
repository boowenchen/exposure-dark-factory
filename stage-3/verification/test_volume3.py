"""R9 at stage-3 volume: requirements on every release, 180 days of history, as_of reads at random days,
plans over requirement-dense fleets, 50 in flight (reads + as_of reads + writes), kill -9 with history.
Memory: set EXPOSURE_PID to sample the server's VmRSS."""
import json
import os
import random
import threading
import time

import httpx
import pytest

import vers
from lib3 import *
from test_volume2 import big, vtext, timed, pct, LAT, LOCK, VIOL

pytestmark = pytest.mark.heavy
OUT = os.environ.get("VOL_OUT", "/tmp/vb")


def rss_mb():
    pf = os.environ.get("EXPOSURE_PIDFILE")
    if not pf:
        return None
    pid = open(pf).read().strip()
    for line in open(f"/proc/{pid}/status"):
        if line.startswith("VmRSS"):
            return int(line.split()[1]) // 1024


def rq_for(rng, eco, me, pkgs, nver):
    others = [p for e, p in pkgs if e == eco and p != me]
    out = []
    for p in rng.sample(others, rng.randint(0, 10)):
        lo = rng.randrange(nver)
        hi = rng.randrange(lo + 1, nver + 1)
        out.append(rq(p, vtext(eco, lo) if rng.random() < .6 else None, vtext(eco, hi) if hi < nver and rng.random() < .6 else None))
    return out


def load3(http, rng, body, nver=30, quick=False):
    feed, scan, ops = Caller(FEED, http), Caller(SCAN, http), Caller(OPS, http)
    timed("reset", lambda: http.post("/_test/reset", json=body), 10.0)
    pk = [(ECOS[i % 4], f"pkg-{i:02d}") for i in range(100)]
    for eco, p in pk:
        for v in range(nver):
            b = {"package": p, "version": vtext(eco, v), "day": 0, "ecosystem": eco,
                 "requires": rq_for(rng, eco, p, pk, nver)}
            r = timed("release", lambda: feed.post("/releases", b))
            assert r.status_code == 201, (b, r.text)
    for i in range(600):
        eco, p = rng.choice(pk)
        lo, hi = sorted(rng.sample(range(nver), 2))
        b = {"advisory_id": f"ADV-{i:04d}", "package": p, "ecosystem": eco, "severity": rng.randint(0, 100),
             "likelihood": rng.randint(0, 1000), "day": 0,
             "ranges": [{"introduced": vtext(eco, lo), "fixed": vtext(eco, hi)}]}
        r = timed("advisory", lambda: feed.post("/advisories", b))
        assert r.status_code == 201, r.text
    for d in body["deployments"]:
        run = [{"ecosystem": e, "package": p, "version": vtext(e, rng.randrange(min(20, nver)))} for e, p in rng.sample(pk, 30)]
        r = timed("scan", lambda: scan.post(f"/deployments/{d['deployment_id']}/scans", {"day": 0, "packages": run}))
        assert r.status_code == 200, r.text
    return pk


def history(http, rng, body, pk, nver, days=180, slots=40):
    """180 days: each day a few scans, an advisory now and then, a flag, a change, and a plan carried out by scans"""
    scan, ops, feed = Caller(SCAN, http), Caller(OPS, http), Caller(FEED, http)
    deps = [d["deployment_id"] for d in body["deployments"]]
    n_adv = 600
    for day in range(1, days + 1):
        for dep in rng.sample(deps, 8):
            run = [{"ecosystem": e, "package": p, "version": vtext(e, rng.randrange(min(20, nver)))} for e, p in rng.sample(pk, 30)]
            r = timed("scan", lambda: scan.post(f"/deployments/{dep}/scans", {"day": day, "packages": run}))
            assert r.status_code == 200, r.text
        if rng.random() < .2:
            n_adv += 1
            eco, p = rng.choice(pk)
            lo, hi = sorted(rng.sample(range(nver), 2))
            r = timed("advisory", lambda: feed.post("/advisories", {"advisory_id": f"ADV-{n_adv:04d}", "package": p, "ecosystem": eco,
                      "severity": rng.randint(0, 100), "likelihood": 5, "day": day,
                      "ranges": [{"introduced": vtext(eco, lo), "fixed": vtext(eco, hi)}]}))
            assert r.status_code == 201, r.text
        if rng.random() < .1:
            r = timed("change", lambda: ops.post(f"/deployments/{rng.choice(deps)}/changes", {"day": day, "criticality": rng.randint(1, 5)}))
            assert r.status_code == 200, r.text
        if day % int(os.environ.get("PLAN_EVERY", "1")):
            continue
        r = timed("plan", lambda: ops.post("/plans", {"day": day, "slots": slots}), float(os.environ.get("PLAN_LIMIT", "1.0")))
        assert r.status_code == 201, r.text
        by = {}
        for u in r.json()["plan"]["upgrades"]:
            by.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
        for dep, ups in by.items():
            cur = {(p["ecosystem"], p["package"]): p["version"] for p in ops.get(f"/deployments/{dep}").json()["deployment"]["packages"]}
            cur.update(ups)
            r = timed("scan", lambda: scan.post(f"/deployments/{dep}/scans", {"day": day, "packages": [
                {"ecosystem": e, "package": p, "version": v} for (e, p), v in cur.items()]}))
            assert r.status_code == 200, r.text


def read_all(ops, params):
    got, after = [], None
    for _ in range(2000):
        p = {"limit": 500, **params, **({"after": after} if after else {})}
        j = timed("exposures-page", lambda: ops.get("/exposures", params=p)).json()
        got += j["exposures"]
        if not j["has_more"]:
            return got
        after = f"{got[-1]['deployment_id']}/{got[-1]['advisory_id']}"


def test_full_volume_history_as_of_latency_and_memory():
    rng, body = big(21)
    http = httpx.Client(base_url=BASE, timeout=float(os.environ.get("HTTP_TIMEOUT", "12")))
    pk = load3(http, rng, body)
    ops = Caller(OPS, http)
    m0 = rss_mb()
    s = timed("summary", lambda: ops.get("/summary")).json()
    assert s["open_exposures"] > 0
    cur = read_all(ops, {})
    assert len(cur) == s["open_exposures"] and all(isinstance(e["via"], list) for e in cur)
    assert any(len(e["via"]) > 0 for e in cur) and any(e["via"] != [e["package"]] for e in cur), "requirements exercised"
    history(http, rng, body, pk, 30, days=int(os.environ.get("HIST_DAYS", "180")))
    m1 = rss_mb()
    hi = ops.get("/summary").json()["day"]
    assert hi >= int(os.environ.get("HIST_DAYS", "180"))
    # as_of at random days, all pages; consistency: as_of=highest equals current
    assert read_all(ops, {"as_of": hi}) == read_all(ops, {})
    assert timed("as_of-summary", lambda: ops.get("/summary", params={"as_of": hi})).json() == ops.get("/summary").json()
    prev_day_counts = {}
    for _ in range(40):
        a = rng.randint(0, hi)
        sa = timed("as_of-summary", lambda: ops.get("/summary", params={"as_of": a})).json()
        assert sa["day"] == a
        ex = read_all(ops, {"as_of": a})
        assert len(ex) == sa["open_exposures"], a
        assert all(isinstance(e["via"], list) for e in ex)
        for e in ex[:2]:
            timed("as_of-exposures-dep", lambda: ops.get("/exposures", params={"as_of": a, "deployment_id": e["deployment_id"], "limit": 100}))
        dep = rng.choice(body["deployments"])["deployment_id"]
        dj = timed("as_of-deployment", lambda: ops.get(f"/deployments/{dep}", params={"as_of": a})).json()["deployment"]
        assert dj["last_scan_day"] is None or dj["last_scan_day"] <= a
    # an as_of=0 read after 180 days
    timed("as_of-0", lambda: ops.get("/exposures", params={"as_of": 0, "limit": 500}))
    m2 = rss_mb()
    exp = timed("export", lambda: http.get("/_test/export"), 10.0)
    out = {l: pct(l) for l in sorted({l for l, _ in LAT})}
    out["violations_over_limit"] = VIOL
    out["rss_mb"] = {"after_load": m0, "after_180_days": m1, "after_as_of_reads": m2, "export_bytes": len(exp.content)}
    print("LATENCY_MS", json.dumps(out))
    os.makedirs(OUT, exist_ok=True)
    open(f"{OUT}/latency-volume3.json", "w").write(json.dumps(out, indent=1))
    if m2:
        assert m2 < 2500, f"RSS {m2} MiB"


def test_burst_50_in_flight_with_as_of_reads():
    rng, body = big(22)
    http = httpx.Client(base_url=BASE, timeout=float(os.environ.get("HTTP_TIMEOUT", "12")))
    pk = load3(http, rng, body, nver=12)
    history(http, rng, body, pk, 12, days=30, slots=20)
    hi = Caller(OPS, http).get("/summary").json()["day"]
    stop = time.monotonic() + float(os.environ.get("BURST_SECONDS", "20"))
    errs, counts = [], [0]

    def worker(i):
        h = httpx.Client(base_url=BASE, timeout=5.0)
        r = random.Random(100 + i)
        scan, ops, feed = Caller(SCAN, h), Caller(OPS, h), Caller(FEED, h)
        n = 0
        while time.monotonic() < stop:
            n += 1
            try:
                k = r.random()
                dep = f"dep{r.randrange(300):03d}"
                a = r.randint(0, hi)
                if k < .15:
                    res = timed("b-summary", lambda: ops.get("/summary"))
                elif k < .3:
                    res = timed("b-exposures", lambda: ops.get("/exposures", params={"limit": 100, "ecosystem": r.choice(ECOS)}))
                elif k < .45:
                    res = timed("b-as_of-summary", lambda: ops.get("/summary", params={"as_of": a}))
                elif k < .6:
                    res = timed("b-as_of-exposures", lambda: ops.get("/exposures", params={"limit": 100, "as_of": a}))
                elif k < .7:
                    res = timed("b-as_of-deployment", lambda: ops.get(f"/deployments/{dep}", params={"as_of": a}))
                elif k < .9:
                    run = [{"ecosystem": e, "package": p, "version": vtext(e, r.randrange(10))} for e, p in r.sample(pk, 30)]
                    res = timed("b-scan", lambda: scan.post(f"/deployments/{dep}/scans", {"day": hi, "packages": run}))
                elif k < .95:
                    e, p = r.choice(pk)
                    res = timed("b-release", lambda: feed.post("/releases", {"ecosystem": e, "package": p, "version": vtext(e, r.randrange(12, 40)),
                                "day": hi, "requires": rq_for(r, e, p, pk, 12)}))
                else:
                    e, p = r.choice(pk)
                    res = timed("b-yank", lambda: feed.post("/yanks", {"ecosystem": e, "package": p, "version": vtext(e, r.randrange(12)), "day": hi}))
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
    open(f"{OUT}/latency-burst3.json", "w").write(json.dumps({"requests": counts[0], "rss_mb": rss_mb(), **out}, indent=1))
    assert not errs, errs[:5]


def test_kill9_with_history_every_response_and_every_as_of_stays_true(restart):
    rng, body = big(23)
    http = httpx.Client(base_url=BASE, timeout=float(os.environ.get("HTTP_TIMEOUT", "12")))
    pk = load3(http, rng, body, nver=8)
    history(http, rng, body, pk, 8, days=25, slots=20)
    ops = Caller(OPS, http)
    hi = ops.get("/summary").json()["day"]
    pl = timed("plan", lambda: ops.post("/plans", {"day": hi + 1, "slots": 20}, k="pk-v3"))
    assert pl.status_code == 201
    rel1 = Caller(FEED, http).post("/releases", {"package": "late", "version": "1.0.0", "day": hi + 1, "ecosystem": "wren",
                                                "requires": [rq("pkg-01", "1.0.0", None)]}, k="rk-v3")
    assert rel1.status_code == 201
    days = [0, 1, hi // 2, hi, hi + 1]

    def view(c):
        return [(c.get("/summary", params={"as_of": a}).json(), c.get("/exposures", params={"as_of": a, "limit": 500}).json(),
                 c.get("/deployments/dep001", params={"as_of": a}).json()) for a in days]
    canon = lambda e: json.dumps(e, sort_keys=True)  # noqa: E731
    def norm_export(doc):
        """the service's own export: order of the exposure_history list is not behaviour (as_of views are compared above)"""
        doc = dict(doc)
        if isinstance(doc.get("exposure_history"), list):
            doc["exposure_history"] = sorted(canon(e) for e in doc["exposure_history"])
        return doc
    before = (view(ops), ops.get("/summary").json(), norm_export(http.get("/_test/export").json()))
    restart()
    ops2 = Caller(OPS, httpx.Client(base_url=BASE, timeout=12.0))
    after = (view(ops2), ops2.get("/summary").json(), norm_export(ops2.http.get("/_test/export").json()))
    assert after[0] == before[0], "as_of views changed across kill -9"
    assert after[1] == before[1] and after[2] == before[2]
    for call, first in ((lambda: ops2.post("/plans", {"day": hi + 1, "slots": 20}, k="pk-v3"), pl),
                        (lambda: Caller(FEED, ops2.http).post("/releases", {"package": "late", "version": "1.0.0", "day": hi + 1, "ecosystem": "wren",
                                                                           "requires": [rq("pkg-01", "1.0.0", None)]}, k="rk-v3"), rel1)):
        again = call()
        assert (again.status_code, again.json()) == (first.status_code, first.json())
    expect(ops2.get("/summary", params={"as_of": hi + 2}), 422, "validation_failed")
    # stage-3 export/import round trip into the same service keeps history
    doc = ops2.http.get("/_test/export").json()
    assert ops2.http.post("/_test/import", json=doc).status_code == 204
    assert view(ops2) == before[0]
