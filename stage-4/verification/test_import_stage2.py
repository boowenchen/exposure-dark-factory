"""R8 — a document exported by the sealed stage-2 binary (EXPOSURE2_BIN, see build_prev.sh) is imported by the
stage-3 service under test: state, ecosystems, quarter, completed responses, tokens, and the as_of floor."""
import random

import httpx
import pytest

import lib
from lib import *
from lib3 import rq
from test_import_stage1 import Recorder, strip_eco

VER = {"plain": lambda r: f"{r.randint(1, 2)}.{r.randint(0, 4)}.0", "wren": lambda r: f"{r.randint(1, 2)}.{r.randint(0, 4)}.0",
       "heron": lambda r: f"{r.randint(1, 2)}.{r.randint(0, 4)}", "crane": lambda r: f"{r.randint(1, 2)}.{r.randint(0, 4)}-{r.randint(0, 2)}"}
ECOS3 = ("plain", "wren", "heron", "crane")
NAMES = ["libz", "api", "worker"]


def play2(rec, rng, d0, d1, slots=4):
    pool = {}
    for day in range(d0, d1 + 1):
        for _ in range(rng.randint(1, 4)):
            eco, p = rng.choice(ECOS3), rng.choice(NAMES)
            v = VER[eco](rng)
            body = {"package": p, "version": v, "day": day, **({} if eco == "plain" and rng.random() < .5 else {"ecosystem": eco})}
            r = rec.call("feed", "POST", "/releases", body)
            if r.status_code == 201:
                pool.setdefault((eco, p), []).append(v)
        if rng.random() < 0.7 and pool:
            eco, p = rng.choice(sorted(pool))
            lo, hi = sorted(rng.sample(pool[(eco, p)], 2)) if len(set(pool[(eco, p)])) > 1 else (None, None)
            rec.call("feed", "POST", "/advisories", {"advisory_id": f"A{day:03d}{rng.randint(0, 9)}", "package": p, "ecosystem": eco,
                     "ranges": [{"introduced": None, "fixed": hi}], "severity": rng.choice([30, 60, 80, 95]),
                     "likelihood": rng.randint(0, 1000), "day": day})
        if rng.random() < 0.25:
            rec.call("feed", "POST", "/yanks", {"package": rng.choice(NAMES), "ecosystem": rng.choice(ECOS3), "version": "1.0.0", "day": day})
        if rng.random() < 0.2:
            rec.call("ops", "POST", "/freezes", {"deployment_id": rng.choice(["d1", "d2"]), "from": day, "until": day + 2, "day": day})
        for dep in rng.sample(["d1", "d2", "d3"], 2):
            pk = []
            for (eco, p), vs in sorted(pool.items()):
                if rng.random() < 0.6:
                    pk.append({"ecosystem": eco, "package": p, "version": rng.choice(vs)})
            rec.call("scanner", "POST", f"/deployments/{dep}/scans", {"day": day, "packages": pk})
        if rng.random() < 0.3:
            rec.call("ops", "POST", f"/deployments/{rng.choice(['d1', 'd2'])}/changes", {"day": day, "criticality": rng.randint(1, 5)})
        if rng.random() < 0.3:
            rec.call("feed", "POST", "/releases", {"package": "libz", "version": "9.9.9", "day": max(0, day - 1)})
        r = rec.call("ops", "POST", "/plans", {"day": day, "slots": slots})
        if r.status_code == 201:
            by = {}
            for u in r.json()["plan"]["upgrades"]:
                by.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
            for dep, ups in by.items():
                cur = {(p["ecosystem"], p["package"]): p["version"] for p in
                       rec.http.get(f"/deployments/{dep}", headers={"Authorization": f"Bearer {rec.tokens['ops']}"}).json()["deployment"]["packages"]}
                cur.update(ups)
                rec.call("scanner", "POST", f"/deployments/{dep}/scans",
                         {"day": day, "packages": [{"ecosystem": e, "package": p, "version": v} for (e, p), v in sorted(cur.items())]})
    return pool


def snap(base, tokens):
    http = httpx.Client(base_url=base, timeout=10.0)
    out = {}
    for role in ("ops", "t1", "t2"):
        hd = {"Authorization": f"Bearer {tokens[role]}"}
        exps, after = [], None
        while True:
            p = {"limit": 7, **({"after": after} if after else {})}
            j = http.get("/exposures", params=p, headers=hd).json()
            exps += j["exposures"]
            if not j["has_more"]:
                break
            after = f"{exps[-1]['deployment_id']}/{exps[-1]['advisory_id']}"
        out[role] = {"exposures": exps,
                     "deployments": {d: http.get(f"/deployments/{d}", headers=hd).json() for d in ("d1", "d2", "d3")}}
    out["summary"] = http.get("/summary", headers={"Authorization": f"Bearer {tokens['ops']}"}).json()
    return out


def strip_eco2(x):
    if isinstance(x, dict):
        return {k: strip_eco2(v) for k, v in x.items() if k not in ("via", "requires", "accepted_until", "amended_day", "withdrawn_day")}
    if isinstance(x, list):
        return [strip_eco2(v) for v in x]
    return x


def all_vias(x, out):
    if isinstance(x, dict):
        if "advisory_id" in x and "deployment_id" in x:
            out.append((x["package"], x["via"]))
        for v in x.values():
            all_vias(v, out)
    elif isinstance(x, list):
        for v in x:
            all_vias(v, out)


@pytest.mark.parametrize("seed", [31, 32, 33])
def test_import_stage2_export(stage2, seed):
    rng = random.Random(seed)
    body = default_reset([{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                          {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [1, 4, 6]},
                          {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": list(range(7))}])
    rec = Recorder(stage2.base, body)
    r = rec.call("ops", "POST", "/tokens", {"team_id": "t1", "token": "t1-new", "day": 0})
    rec.tokens["t1"] = "t1-new"
    r = rec.call("ops", "POST", "/tokens", {"role": "scanner", "token": "scan-2", "day": 0})
    rec.tokens["scanner"] = "scan-2"
    play2(rec, rng, 0, 16)
    assert any(x["status"] == 201 and x["path"] == "/plans" for x in rec.log)
    assert any(x["path"] == "/releases" and x["status"] == 201 for x in rec.log)
    assert any(x["status"] >= 400 for x in rec.log)
    doc = httpx.get(f"{stage2.base}/_test/export", timeout=10).json()
    before = snap(stage2.base, rec.tokens)
    assert before["ops"]["exposures"], "workload produced no exposures"
    highest = before["summary"]["day"]

    w = World()
    r = w.http.post("/_test/import", json=doc)
    assert r.status_code == 204, (r.status_code, r.text[:300])
    after = snap(lib.BASE, rec.tokens)
    vias = []
    all_vias(after, vias)
    assert vias and all(v == [p] for p, v in vias), "no release has requirements: every package is top-level"
    assert strip_eco2(after) == strip_eco2(before)
    # releases carry requires: [] now
    # completed responses are repeated exactly as they were
    for e in rec.log:
        h = {"Authorization": f"Bearer {rec.tokens[e['role']]}", "Idempotency-Key": e["key"]}
        r = w.http.post(e["path"], json=e["body"], headers=h)
        assert r.status_code == e["status"], (e["path"], e["body"], r.status_code, r.text[:200], e["json"])
        assert r.json() == e["json"], (e["path"], r.json(), e["json"])
    assert strip_eco2(snap(lib.BASE, rec.tokens)) == strip_eco2(before)
    # as_of: at least the highest recorded day
    ops = Caller(OPS, w.http)
    cur = ops.get("/summary").json()
    assert ops.get("/summary", params={"as_of": highest}).json() == cur
    assert ops.get("/exposures", params={"as_of": highest}).json() == ops.get("/exposures").json()
    assert Caller(rec.tokens["ops"], w.http).get("/deployments/d1", params={"as_of": highest}).json() == \
        Caller(rec.tokens["ops"], w.http).get("/deployments/d1").json()
    for lower in range(0, highest):
        for path in ("/summary", "/exposures", "/deployments/d1"):
            expect(ops.get(path, params={"as_of": lower}), 422, "validation_failed")
    expect(ops.get("/summary", params={"as_of": highest + 1}), 422, "validation_failed")
    # tokens
    assert w.http.get("/deployments/d1", headers={"Authorization": f"Bearer {rec.tokens['t1']}"}).status_code == 200
    assert w.http.get("/deployments/d1", headers={"Authorization": f"Bearer {TEAM_TOK['t1']}"}).status_code == 401
    r = ops.post("/tokens", {"team_id": "t1", "token": TEAM_TOK["t1"], "day": highest})
    expect(r, 409, "token_taken")
    # the quarter continues from where the export left it
    last = max(x["body"]["day"] for x in rec.log if x["path"] == "/plans" and x["status"] == 201)
    expect(ops.post("/plans", {"day": last, "slots": 3}), 409, "already_planned")
    expect(ops.post("/plans", {"day": max(0, highest - 1), "slots": 3}), 409, "stale_time") if highest > 0 else None
    # new work after the import: history starts at the import (as_of = highest shows the imported state)
    imported = {"summary": ops.get("/summary", params={"as_of": highest}).json(),
                "exposures": ops.get("/exposures", params={"as_of": highest}).json()}
    imported_d3 = ops.get("/deployments/d3", params={"as_of": highest}).json()
    d = highest + 2
    feed = Caller(FEED, w.http)
    expect(feed.post("/releases", {"package": "newlib", "version": "1.0.0", "day": d,
                                   "requires": [rq("libz", None, None)]}), 201)
    expect(feed.post("/releases", {"package": "newlib", "version": "1.0.1", "day": d, "ecosystem": "plain"}), 201)
    scn = Caller(rec.tokens["scanner"], w.http)
    expect(scn.post("/deployments/d3/scans", {"day": d, "packages": [{"package": "newlib", "version": "1.0.0"}]}), 200)
    assert ops.get("/summary", params={"as_of": highest}).json() == imported["summary"]
    assert ops.get("/exposures", params={"as_of": highest}).json() == imported["exposures"]
    assert ops.get("/summary", params={"as_of": d - 1}).json()["day"] == d - 1
    assert ops.get("/summary", params={"as_of": d - 1}).json()["open_exposures"] == imported["summary"]["open_exposures"]
    expect(ops.get("/summary", params={"as_of": highest - 1}), 422, "validation_failed") if highest > 0 else None
    d3 = ops.get("/deployments/d3", params={"as_of": d}).json()["deployment"]
    assert [p["package"] for p in d3["packages"]] == ["newlib"] and d3["last_scan_day"] == d
    assert ops.get("/deployments/d3", params={"as_of": d - 1}).json() == imported_d3
    assert ops.get("/deployments/d3", params={"as_of": highest}).json() == imported_d3


def test_import_unrecognised_documents_change_nothing(stage2):
    rng = random.Random(5)
    body = default_reset()
    rec = Recorder(stage2.base, body)
    play2(rec, rng, 0, 4)
    doc = httpx.get(f"{stage2.base}/_test/export", timeout=10).json()
    w = World()
    assert w.release("keepme", "1.0.0", 0).status_code == 201
    before = w.http.get("/_test/export").json()
    for bad in ({}, [], "x", 5, None, {"teams": []}, {"zz": 1}):
        r = w.http.post("/_test/import", json=bad)
        assert r.status_code == 422 and code(r) == "validation_failed", (bad, r.status_code)
    r = w.http.post("/_test/import", content=b"{not json", headers={"Content-Type": "application/json"})
    assert r.status_code == 422
    assert w.http.get("/_test/export").json() == before
    assert w.release("keepme", "1.0.0", 0).status_code == 409
    assert w.http.post("/_test/import", json=doc).status_code == 204     # and the real document still imports
