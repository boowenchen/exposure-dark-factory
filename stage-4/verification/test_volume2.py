"""E9 at stage-2 volume: 4 ecosystems, freezes and yanks, 50 in flight, 1 s per request, kill -9 durability."""
import json
import os
import random
import threading
import time

import httpx
import pytest

import vers
from lib import *

pytestmark = pytest.mark.heavy
LAT = []
LOCK = threading.Lock()
VIOL = []


def timed(label, fn, limit=1.0):
    t = time.monotonic()
    r = fn()
    d = time.monotonic() - t
    with LOCK:
        LAT.append((label, d))
    if d >= limit:
        if os.environ.get("LAT_SOFT"):
            with LOCK:
                VIOL.append((label, round(d, 3)))
        else:
            assert d < limit, f"{label} took {d:.3f}s (limit {limit}s)"
    return r


def vtext(eco, i):
    return {"plain": f"1.{i}.0", "wren": f"1.{i}.0" if i % 3 else f"1.{i}.0-rc.1", "heron": f"1.{i}",
            "crane": f"1.{i}-1"}[eco]


def big(seed=5):
    rng = random.Random(seed)
    teams = [f"t{i}" for i in range(20)]
    deps = [{"deployment_id": f"dep{i:03d}", "team_id": teams[i % 20], "criticality": 1 + i % 5,
             "windows": sorted(rng.sample(range(7), rng.randint(1, 7)))} for i in range(300)]
    body = {"teams": [{"team_id": t, "token": f"tk-{t}"} for t in teams], "deployments": deps,
            "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
    return rng, body


def load(http, rng, body, nver=30):
    feed, scan, ops = Caller(FEED, http), Caller(SCAN, http), Caller(OPS, http)
    timed("reset", lambda: http.post("/_test/reset", json=body), 10.0)
    pk = [(ECOS[i % 4], f"pkg-{i:02d}") for i in range(100)]
    for eco, p in pk:
        for v in range(nver):
            b = {"package": p, "version": vtext(eco, v), "day": 0}
            if eco != "plain" or v % 2:
                b["ecosystem"] = eco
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
    for d in body["deployments"]:
        a = rng.randint(1, 10)
        r = timed("freeze", lambda: ops.post("/freezes", {"deployment_id": d["deployment_id"], "from": a, "until": a + 2, "day": 0}))
        assert r.status_code == 201, r.text
    for eco, p in rng.sample(pk, 60):
        for v in rng.sample(range(nver // 2, nver), 3):
            r = timed("yank", lambda: feed.post("/yanks", {"ecosystem": eco, "package": p, "version": vtext(eco, v), "day": 0}))
            assert r.status_code == 200, r.text
    return pk


def pct(label):
    xs = sorted(d for l, d in LAT if l == label)
    if not xs:
        return None
    return {"n": len(xs), "p50": round(xs[len(xs) // 2] * 1000, 1), "p99": round(xs[int(len(xs) * .99)] * 1000, 1),
            "max": round(xs[-1] * 1000, 1)}


def test_full_volume_with_four_ecosystems_freezes_and_yanks():
    rng, body = big()
    http = httpx.Client(base_url=BASE, timeout=12.0)
    pk = load(http, rng, body)
    ops = Caller(OPS, http)
    s = timed("summary", lambda: ops.get("/summary")).json()
    assert s["open_exposures"] > 0
    got, after = [], None
    for _ in range(1000):
        p = {"limit": 500, **({"after": after} if after else {})}
        j = timed("exposures", lambda: ops.get("/exposures", params=p)).json()
        got += j["exposures"]
        if not j["has_more"]:
            break
        after = f"{got[-1]['deployment_id']}/{got[-1]['advisory_id']}"
    assert len(got) == s["open_exposures"]
    for eco in ECOS:
        n = len(timed("exposures-eco", lambda: ops.get("/exposures", params={"ecosystem": eco, "limit": 500})).json()["exposures"])
        assert n == min(500, sum(1 for e in got if e["ecosystem"] == eco))
    frozen = {d["deployment_id"] for d in body["deployments"]}
    for day in range(1, 15):
        slots = rng.choice([0, 5, 50, 1000])
        r = timed("plan", lambda: ops.post("/plans", {"day": day, "slots": slots}))
        assert r.status_code == 201, r.text
        ups = r.json()["plan"]["upgrades"]
        win = {d["deployment_id"]: d["windows"] for d in body["deployments"]}
        seen = set()
        shared = set()
        n_slots = 0
        for u in ups:
            assert day % 7 in win[u["deployment_id"]]
            k = (u["deployment_id"], u["ecosystem"], u["package"])
            assert k not in seen
            seen.add(k)
            if u["ecosystem"] == "plain":
                n_slots += 1
            else:
                shared.add((u["ecosystem"], u["package"], vers.parse(u["ecosystem"], u["version"]) and
                            json.dumps(vers.parse(u["ecosystem"], u["version"]), default=str)))
        assert n_slots + len(shared) <= slots, (day, slots, n_slots, len(shared))
    out = {l: pct(l) for l in sorted({l for l, _ in LAT})}
    print("LATENCY_MS", json.dumps(out))
    open(os.environ.get("LATENCY_OUT", "/tmp/vb/latency-volume.json"), "w").write(json.dumps(out, indent=1))


def test_burst_50_in_flight():
    rng, body = big(6)
    http = httpx.Client(base_url=BASE, timeout=12.0)
    pk = load(http, rng, body, nver=12)
    stop = time.monotonic() + float(os.environ.get("BURST_SECONDS", "20"))
    errs, counts = [], [0]

    def worker(i):
        h = httpx.Client(base_url=BASE, timeout=5.0)
        r = random.Random(i)
        scan, ops, feed = Caller(SCAN, h), Caller(OPS, h), Caller(FEED, h)
        n = 0
        while time.monotonic() < stop:
            n += 1
            try:
                k = r.random()
                dep = f"dep{r.randrange(300):03d}"
                if k < .25:
                    res = timed("b-summary", lambda: ops.get("/summary"))
                elif k < .45:
                    res = timed("b-exposures", lambda: ops.get("/exposures", params={"limit": 100, "ecosystem": r.choice(ECOS)}))
                elif k < .55:
                    res = timed("b-deployment", lambda: ops.get(f"/deployments/{dep}"))
                elif k < .8:
                    run = [{"ecosystem": e, "package": p, "version": vtext(e, r.randrange(10))} for e, p in r.sample(pk, 30)]
                    res = timed("b-scan", lambda: scan.post(f"/deployments/{dep}/scans", {"day": 0, "packages": run}))
                elif k < .9:
                    res = timed("b-freeze", lambda: ops.post("/freezes", {"deployment_id": dep, "from": r.randint(0, 20),
                                                                         "until": 30, "day": 0}))
                else:
                    e, p = r.choice(pk)
                    res = timed("b-yank", lambda: feed.post("/yanks", {"ecosystem": e, "package": p, "version": vtext(e, r.randrange(12)), "day": 0}))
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
    print("BURST", counts[0], json.dumps(out))
    open(os.environ.get("BURST_OUT", "/tmp/vb/latency-burst.json"), "w").write(json.dumps({"requests": counts[0], **out}, indent=1))
    assert not errs, errs[:5]


def test_kill9_after_volume_every_response_stays_true(restart):
    rng, body = big(7)
    http = httpx.Client(base_url=BASE, timeout=12.0)
    load(http, rng, body, nver=8)
    ops = Caller(OPS, http)
    pl = timed("plan", lambda: ops.post("/plans", {"day": 3, "slots": 20}, k="pk-3"))
    assert pl.status_code == 201
    frz = ops.post("/freezes", {"deployment_id": "dep001", "from": 40, "until": 41, "day": 3}, k="fk-3")
    yk = Caller(FEED, http).post("/yanks", {"package": "pkg-00", "version": "1.1.0", "day": 3}, k="yk-3")
    before = (ops.get("/summary").json(), ops.get("/exposures", params={"limit": 500}).json(),
              http.get("/_test/export").json())
    restart()
    ops2 = Caller(OPS, httpx.Client(base_url=BASE, timeout=12.0))
    after = (ops2.get("/summary").json(), ops2.get("/exposures", params={"limit": 500}).json(),
             ops2.http.get("/_test/export").json())
    assert after[0] == before[0] and after[1] == before[1]
    assert after[2] == before[2]
    for call, first in ((lambda: ops2.post("/plans", {"day": 3, "slots": 20}, k="pk-3"), pl),
                        (lambda: ops2.post("/freezes", {"deployment_id": "dep001", "from": 40, "until": 41, "day": 3}, k="fk-3"), frz),
                        (lambda: Caller(FEED, ops2.http).post("/yanks", {"package": "pkg-00", "version": "1.1.0", "day": 3}, k="yk-3"), yk)):
        again = call()
        assert (again.status_code, again.json()) == (first.status_code, first.json())
    # yank/freeze effects survive: the already-yanked release is refused, a plan on a frozen day skips it
    assert Caller(FEED, ops2.http).post("/yanks", {"package": "pkg-00", "version": "1.1.0", "day": 4}).status_code == 409
    r = ops2.post("/plans", {"day": 40, "slots": 1000})
    assert all(u["deployment_id"] != "dep001" for u in r.json()["plan"]["upgrades"])
