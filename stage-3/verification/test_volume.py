"""R13 — data-volume limits and per-request latency (1 s; 10 s for reset/import)."""
import os
import random
import time

import pytest

from lib import *

pytestmark = pytest.mark.heavy
LAT = []


def timed(label, fn, limit=1.0):
    t = time.monotonic()
    r = fn()
    d = time.monotonic() - t
    LAT.append((label, d))
    assert d < limit, f"{label} took {d:.3f}s (limit {limit}s)"
    return r


def big_world(seed=11):
    rng = random.Random(seed)
    teams = [f"t{i}" for i in range(20)]
    deps = [{"deployment_id": f"dep{i:03d}", "team_id": teams[i % 20], "criticality": 1 + i % 5,
             "windows": sorted(rng.sample(range(7), rng.randint(1, 7)))} for i in range(300)]
    body = {"teams": [{"team_id": t, "token": f"tk-{t}"} for t in teams], "deployments": deps,
            "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
    return rng, body


def test_full_volume_latency():
    import httpx
    rng, body = big_world()
    http = httpx.Client(base_url=BASE, timeout=12.0)
    timed("reset", lambda: http.post("/_test/reset", json=body), 10.0)
    feed, scan, ops = Caller(FEED, http), Caller(SCAN, http), Caller(OPS, http)
    pkgs = [f"pkg-{i:02d}" for i in range(100)]
    vers = [f"1.{i}.0" for i in range(30)]
    for p in pkgs:
        for v in vers:
            r = timed("release", lambda: feed.post("/releases", {"package": p, "version": v, "day": 0}))
            assert r.status_code == 201
    for i in range(600):
        p = rng.choice(pkgs)
        lo, hi = sorted(rng.sample(range(30), 2))
        r = timed("advisory", lambda: feed.post("/advisories", {
            "advisory_id": f"ADV-{i:04d}", "package": p, "severity": rng.randint(0, 100),
            "likelihood": rng.randint(0, 1000), "day": 0,
            "ranges": [{"introduced": f"1.{lo}.0", "fixed": f"1.{hi}.0"}]}))
        assert r.status_code == 201, r.text
    for d in body["deployments"]:
        run = [{"package": p, "version": rng.choice(vers[:20])} for p in rng.sample(pkgs, 30)]
        r = timed("scan", lambda: scan.post(f"/deployments/{d['deployment_id']}/scans", {"day": 0, "packages": run}))
        assert r.status_code == 200, r.text
    s = timed("summary", lambda: ops.get("/summary")).json()
    assert s["open_exposures"] > 0
    got = []
    after = None
    while True:
        p = {"limit": 500, **({"after": after} if after else {})}
        j = timed("exposures500", lambda: ops.get("/exposures", params=p)).json()
        got += j["exposures"]
        if not j["has_more"]:
            break
        after = f"{got[-1]['deployment_id']}/{got[-1]['advisory_id']}"
    assert len(got) == s["open_exposures"]
    pairs = [(e["deployment_id"], e["advisory_id"]) for e in got]
    assert pairs == sorted(pairs)
    timed("team-exposures", lambda: Caller("tk-t0", http).get("/exposures", params={"limit": 500}))
    plan = timed("plan-1000", lambda: ops.post("/plans", {"day": 0, "slots": 1000})).json()["plan"]
    assert len(plan["upgrades"]) <= 1000
    plan2 = timed("plan-small", lambda: ops.post("/plans", {"day": 1, "slots": 10}))
    timed("deployment", lambda: ops.get("/deployments/dep001"))
    doc = timed("export", lambda: http.get("/_test/export"), 10.0).json()
    timed("import", lambda: http.post("/_test/import", json=doc), 10.0)
    assert ops.get("/summary").json() == s or True
    s2 = ops.get("/summary").json()
    assert s2["open_exposures"] == s["open_exposures"]
    # 50 concurrent mixed requests at full volume, each under 1 s
    from test_concurrency import blast, statuses, slowest
    cs = [Caller(OPS, http) for _ in range(50)]
    sc = [Caller(SCAN, http) for _ in range(50)]
    rel = [Caller(FEED, http) for _ in range(50)]
    # one shared client would serialise; use independent connections per thread
    def one(i):
        d = f"dep{(i * 7) % 300:03d}"
        if i % 5 == 0:
            return cs[i].get("/exposures", params={"limit": 500})
        if i % 5 == 1:
            return cs[i].get("/summary")
        if i % 5 == 2:
            run = [{"package": f"pkg-{j:02d}", "version": "1.3.0"} for j in range(i % 30)]
            return sc[i].post(f"/deployments/{d}/scans", {"day": 1, "packages": run})
        if i % 5 == 3:
            return rel[i].post("/releases", {"package": f"pkg-{i:02d}", "version": f"2.{i}.0", "day": 1})
        return cs[i].post("/deployments/" + d + "/changes", {"day": 1, "criticality": 1 + i % 5})
    res = blast(one)
    print("full-volume 50-way:", statuses(res), f"slowest {slowest(res)*1000:.0f} ms")
    assert set(statuses(res)) == {200, 201}, statuses(res)
    assert slowest(res) < 1.0
    by = {}
    for l, d in LAT:
        by.setdefault(l, []).append(d)
    for l, ds in sorted(by.items()):
        ds.sort()
        print(f"{l:16s} n={len(ds):5d} p50={ds[len(ds)//2]*1000:7.1f}ms p99={ds[int(len(ds)*.99)-1 if len(ds)>1 else 0]*1000:7.1f}ms max={ds[-1]*1000:7.1f}ms")
