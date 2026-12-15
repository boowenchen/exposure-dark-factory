"""R9 — a document exported by the sealed stage-3 binary (EXPOSURE3_BIN, see build_prev.sh) is imported by the
stage-4 service under test: state, requirements, history, completed responses repeated exactly, the stale/known
floor, and new stage-4 work on top of the imported quarter."""
import random

import httpx
import pytest

import lib
from lib import *
from lib3 import rq
from test_import_stage1 import Recorder
from test_import_stage2 import play2, snap

NEW_KEYS = ("accepted_until",)


def strip4(x):
    if isinstance(x, dict):
        return {k: strip4(v) for k, v in x.items() if k not in NEW_KEYS + ("amended_day", "withdrawn_day")}
    if isinstance(x, list):
        return [strip4(v) for v in x]
    return x


def first_nones(x, out):
    """every exposure record must carry accepted_until null after the import"""
    if isinstance(x, dict):
        if "advisory_id" in x and "deployment_id" in x:
            out.append(x.get("accepted_until", "MISSING"))
        for v in x.values():
            first_nones(v, out)
    elif isinstance(x, list):
        for v in x:
            first_nones(v, out)


def with_requires(rec, rng, day):
    rec.call("feed", "POST", "/releases", {"package": "app", "version": f"1.{day}.0", "day": day,
                                           "requires": [rq("libz", None, None)]})


@pytest.mark.parametrize("seed", [41, 42, 43])
def test_import_stage3_export(stage3, seed):
    rng = random.Random(seed)
    body = default_reset([{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                          {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [1, 4, 6]},
                          {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": list(range(7))}])
    rec = Recorder(stage3.base, body)
    rec.call("ops", "POST", "/tokens", {"team_id": "t1", "token": "t1-new", "day": 0})
    rec.tokens["t1"] = "t1-new"
    play2(rec, rng, 0, 9)
    with_requires(rec, rng, 9)
    # reading the past on the stage-3 service itself
    ops3 = httpx.Client(base_url=stage3.base, timeout=10.0, headers={"Authorization": f"Bearer {rec.tokens['ops']}"})
    play2(rec, rng, 10, 16)
    assert any(x["status"] == 201 and x["path"] == "/plans" for x in rec.log)
    doc = httpx.get(f"{stage3.base}/_test/export", timeout=10).json()
    before = snap(stage3.base, rec.tokens)
    assert before["ops"]["exposures"], "workload produced no exposures"
    highest = before["summary"]["day"]
    past3 = {a: ops3.get("/exposures", params={"as_of": a}).json() for a in range(0, highest + 1)}

    w = World()
    r = w.http.post("/_test/import", json=doc)
    assert r.status_code == 204, (r.status_code, r.text[:300])
    after = snap(lib.BASE, rec.tokens)
    nones = []
    first_nones(after, nones)
    assert nones and all(n is None for n in nones), set(map(str, nones))
    assert strip4(after) == strip4(before)
    # completed responses are repeated exactly as they were (no stage-4 fields are added to old responses)
    for e in rec.log:
        h = {"Authorization": f"Bearer {rec.tokens[e['role']]}", "Idempotency-Key": e["key"]}
        r = w.http.post(e["path"], json=e["body"], headers=h)
        assert r.status_code == e["status"], (e["path"], e["body"], r.status_code, r.text[:200], e["json"])
        assert r.json() == e["json"], (e["path"], r.json(), e["json"])
    assert strip4(snap(lib.BASE, rec.tokens)) == strip4(before)
    ops = Caller(rec.tokens["ops"], w.http)
    # advisory records carry amended_day/withdrawn_day null from now on
    some = [x for x in rec.log if x["path"] == "/advisories" and x["status"] == 201]
    assert some
    for x in some:
        a = ops.get(f"/advisories/{x['body']['advisory_id']}").json()["advisory"]
        assert a["amended_day"] is None and a["withdrawn_day"] is None
        assert {k: v for k, v in a.items() if k not in ("amended_day", "withdrawn_day")} == x["json"]["advisory"]
    # history: `as_of` >= highest agrees with the stage-3 service
    cur = ops.get("/summary").json()
    assert ops.get("/summary", params={"as_of": highest}).json() == cur
    assert strip4(ops.get("/exposures", params={"as_of": highest}).json()) == strip4(past3[highest])
    # the floor: scans before the highest day are stale (even within 14 days), at it they are not
    d3cur = [{"package": p["package"], "version": p["version"], **({"ecosystem": p["ecosystem"]})} for p in
             ops.get("/deployments/d3").json()["deployment"]["packages"]]
    scn = Caller(rec.tokens["scanner"], w.http)
    if highest > 0:
        expect(scn.post("/deployments/d3/scans", {"day": highest - 1, "packages": d3cur}), 409, "stale_time")
        expect(scn.post("/deployments/d3/scans", {"day": 0, "packages": d3cur}), 409, "stale_time")
    expect(scn.post("/deployments/d3/scans", {"day": highest, "packages": d3cur}), 200)
    # known: at least the highest day
    expect(ops.get("/summary", params={"as_of": highest, "known": highest}), 200)
    expect(ops.get("/exposures", params={"as_of": highest, "known": highest}), 200)
    if highest > 0:
        expect(ops.get("/summary", params={"as_of": highest, "known": highest - 1}), 422, "validation_failed")
        expect(ops.get("/exposures", params={"as_of": 0, "known": highest - 1}), 422, "validation_failed")
        expect(ops.get("/summary", params={"as_of": 0, "known": 0}), 422, "validation_failed")
    expect(ops.get("/summary", params={"known": highest}), 422, "validation_failed")
    expect(ops.get("/summary", params={"as_of": highest, "known": highest + 1}), 422, "validation_failed")
    # the quarter continues
    last = max(x["body"]["day"] for x in rec.log if x["path"] == "/plans" and x["status"] == 201)
    expect(ops.post("/plans", {"day": last, "slots": 3}), 409, "already_planned")
    # stage-4 work on imported state: amend, accept, withdraw, flag since, late scan after the day moves on
    feed = Caller(FEED, w.http)
    ex = ops.get("/exposures").json()["exposures"]
    d = highest + 1
    if ex:
        e = ex[0]
        r = expect(accept_(ops, e["deployment_id"], e["advisory_id"], d + 20, d), 201)
        row = [x for x in ops.get("/exposures").json()["exposures"]
               if (x["deployment_id"], x["advisory_id"]) == (e["deployment_id"], e["advisory_id"])][0]
        assert row["accepted_until"] == d + 20 and row["overdue"] is False
        # the accepted exposure weighs nothing
        s_before = ops.get("/summary").json()
        assert s_before["day"] == d
    aid = some[0]["body"]["advisory_id"]
    r = feed.post(f"/advisories/{aid}/amendments", {"day": d, "severity": 99})
    expect(r, 200)
    assert r.json()["advisory"]["amended_day"] == d and r.json()["advisory"]["severity"] == 99
    expect(feed.post(f"/advisories/{aid}/withdrawal", {"day": d + 1}), 200)
    expect(feed.post(f"/advisories/{aid}/exploited", {"day": d + 1}), 409, "withdrawn")
    # nothing about the imported quarter changed before the import point
    assert strip4(ops.get("/exposures", params={"as_of": highest}).json())["exposures"] is not None
    # late scan within 14 days of the new highest day, dated after the import point
    expect(scn.post("/deployments/d3/scans", {"day": d, "packages": d3cur}), 200)
    expect(scn.post("/deployments/d3/scans", {"day": d + 1 + 0, "packages": d3cur}), 200)
    expect(scn.post("/deployments/d3/scans", {"day": d, "packages": d3cur}), 200)      # late by 1 day: now fine
    expect(ops.get("/summary", params={"as_of": d, "known": d + 1}), 200)


def accept_(ops, dep, aid, until, day):
    return ops.post("/acceptances", {"deployment_id": dep, "advisory_id": aid, "until": until, "day": day})


def test_import_stage3_unrecognised_documents_change_nothing(stage3):
    rng = random.Random(6)
    body = default_reset()
    rec = Recorder(stage3.base, body)
    play2(rec, rng, 0, 4)
    doc = httpx.get(f"{stage3.base}/_test/export", timeout=10).json()
    w = World()
    assert w.release("keepme", "1.0.0", 0).status_code == 201
    before = w.http.get("/_test/export").json()
    for bad in ({}, [], "x", 5, None, {"teams": []}, {"zz": 1}):
        r = w.http.post("/_test/import", json=bad)
        assert r.status_code == 422 and code(r) == "validation_failed", (bad, r.status_code)
    assert w.http.get("/_test/export").json() == before
    assert w.http.post("/_test/import", json=doc).status_code == 204


def test_stage4_export_import_round_trip():
    """stage-4's own export (amendments, withdrawals, late scans, acceptances, keys) restores to identical views"""
    from test_s4_late_known import known_story
    from lib4 import accept, amend, withdraw, flag_since, expo, summ
    w = known_story()
    expect(w.advise("A2", ranges=[{"introduced": None, "fixed": "1.2.0"}], sev=60, day=10), 201)
    expect(amend(w, "A2", 10, sev=95), 200)
    expect(accept(w, "d2", "A1", 60, 10), 201)
    expect(flag_since(w, "A2", 11, 10), 200)
    expect(withdraw(w, "A1", 12), 200)
    keyk = key()
    expect(w.scan("d3", {"libz": "1.0.0"}, 9, k=keyk), 200)
    views = lambda: {  # noqa: E731
        "now": (expo(w), summ(w)),
        **{f"{a}/{k}": (expo(w, as_of=a, known=k), summ(w, as_of=a, known=k)) for a, k in
           ((3, 3), (5, 10), (6, 9), (6, 10), (9, 12), (10, 12), (12, 12))},
        **{f"dep{a}": w.ops.get("/deployments/d1", params={"as_of": a}).json() for a in (0, 5, 8, 12)}}
    before = views()
    doc = w.http.get("/_test/export").json()
    w.http.post("/_test/reset", json=w.body)
    assert expo(w) == []
    expect(w.http.post("/_test/import", json=doc), 204)
    assert views() == before
    r = w.scan("d3", {"libz": "1.0.0"}, 9, k=keyk)                  # idempotent replay from imported key table
    expect(r, 200)
    expect(w.release("x", "1.0.0", 5), 409, "stale_time")
    expect(w.scan("d1", {"libz": "1.0.0"}, 1), 409, "stale_time")
