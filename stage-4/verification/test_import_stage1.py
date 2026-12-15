"""E6: a document exported by the sealed stage-1 binary is imported by stage 2.

Stage 1 is built from the sealed stage-1/ tree (EXPOSURE1_BIN) and run as a child process.  A scripted
fortnight with every kind of operation is played against it and against the reference model; then its
export is imported into the stage-2 service under test (EXPOSURE_URL).
"""
import copy
import random

import httpx
import pytest

import lib
from lib import *
from refmodel import Model

PKGS = ["libz", "libq", "a-b", "lib0"]
ROLE_OF = {"feed": FEED, "scanner": SCAN, "ops": OPS, "t1": TEAM_TOK["t1"], "t2": TEAM_TOK["t2"]}


class Recorder:
    """Plays operations on a service, records (role, method, path, body, key, status, json)."""

    def __init__(self, base, body):
        self.base = base
        self.http = httpx.Client(base_url=base, timeout=10.0)
        r = self.http.post("/_test/reset", json=body)
        assert r.status_code == 204, r.text
        self.tokens = dict(ROLE_OF)
        self.log = []
        self.n = 0

    def call(self, role, method, path, body=None, idem=None):
        self.n += 1
        h = {"Authorization": f"Bearer {self.tokens[role]}"}
        if method == "POST":
            h["Idempotency-Key"] = idem or f"k{self.n:05d}"
        r = self.http.request(method, path, json=body, headers=h)
        if method == "POST":
            self.log.append({"role": role, "method": method, "path": path, "body": copy.deepcopy(body),
                             "key": h["Idempotency-Key"], "status": r.status_code, "json": r.json()})
        return r


def rv(rng):
    return f"{rng.randint(0, 2)}.{rng.randint(0, 6)}.{rng.randint(0, 2)}"


def play_days(rec, m, rng, d0, d1, slots=4, model_ok=True):
    """Operations on days d0..d1 (inclusive) against the service in `rec` and the plain model m."""
    for day in range(d0, d1 + 1):
        for _ in range(rng.randint(0, 3)):
            p, v = rng.choice(PKGS), rv(rng)
            r = rec.call("feed", "POST", "/releases", {"package": p, "version": v, "day": day})
            exp = m.release(p, v, day)
            assert (r.status_code, None if r.status_code < 400 else r.json()["error"]["code"]) == exp, (r.text, exp)
        if rng.random() < 0.7:
            aid = f"A{day:03d}{rng.randint(0, 99):02d}"
            pair = sorted((tuple(map(int, rv(rng).split("."))) for _ in range(2)))
            lo, hi = (".".join(map(str, t)) for t in pair)
            ranges = [{"introduced": lo if rng.random() < .8 else None, "fixed": hi if hi != lo else None}]
            sev, lik = rng.choice([20, 50, 75, 95]), rng.randint(0, 1000)
            r = rec.call("feed", "POST", "/advisories", {"advisory_id": aid, "package": rng.choice(PKGS),
                                                         "ranges": ranges, "severity": sev, "likelihood": lik, "day": day})
            if r.status_code == 201:
                b = rec.log[-1]["body"]
                m.advise(aid, b["package"], ranges, sev, lik, day)
        if m.advs and rng.random() < 0.2:
            aid = rng.choice(sorted(m.advs))
            r = rec.call("feed", "POST", f"/advisories/{aid}/exploited", {"day": day})
            assert (r.status_code, None if r.status_code < 400 else r.json()["error"]["code"]) == m.flag(aid, day)
        for dep in rng.sample(["d1", "d2", "d3"], 2):
            avail = [(p, v) for p, vs in sorted(m.releases.items()) for v in sorted(vs)]
            rng.shuffle(avail)
            pk = {}
            for p, v in avail[:4]:
                pk.setdefault(p, v)
            lst = [{"package": p, "version": v} for p, v in sorted(pk.items())]
            r = rec.call("scanner", "POST", f"/deployments/{dep}/scans", {"day": day, "packages": lst})
            assert r.status_code == 200, r.text
            m.scan(dep, lst, day)
        if rng.random() < 0.3:
            body = {"day": day, "criticality": rng.randint(1, 5)}
            r = rec.call("ops", "POST", f"/deployments/{rng.choice(['d1', 'd2'])}/changes", body)
            if r.status_code == 200:
                m.change(rec.log[-1]["path"].split("/")[2], day, criticality=body["criticality"])
        if rng.random() < 0.15:
            rec.call("feed", "POST", "/releases", {"package": "libz", "version": "9.9.9", "day": day - 1})  # stale once
        r = rec.call("ops", "POST", "/plans", {"day": day, "slots": slots})
        if r.status_code == 201:
            ups = r.json()["plan"]["upgrades"]
            ups = [{k: v for k, v in u.items() if k != "ecosystem"} for u in ups]
            assert not m.check_plan(day, slots, ups), (day, ups)
            m.commit_plan(day)
            by = {}
            for u in ups:
                by.setdefault(u["deployment_id"], dict(m.deps[u["deployment_id"]]["packages"]))[u["package"]] = u["version"]
            for dep, run in by.items():
                lst = [{"package": p, "version": v} for p, v in sorted(run.items())]
                rr = rec.call("scanner", "POST", f"/deployments/{dep}/scans", {"day": day, "packages": lst})
                assert rr.status_code == 200
                m.scan(dep, lst, day)


def strip_eco(x):
    if isinstance(x, dict):
        return {k: strip_eco(v) for k, v in x.items() if not (k == "ecosystem" and v == "plain") and k not in ("via", "requires", "accepted_until", "amended_day", "withdrawn_day")}
    if isinstance(x, list):
        return [strip_eco(v) for v in x]
    return x


def snapshot(base, tokens):
    """externally visible state, ecosystem=plain stripped, so stage 1 and stage 2 compare"""
    http = httpx.Client(base_url=base, timeout=10.0)
    hd = {"Authorization": f"Bearer {tokens['ops']}"}
    out = {"summary": http.get("/summary", headers=hd).json()}
    exps, after = [], None
    while True:
        p = {"limit": 500}
        if after:
            p["after"] = after
        j = http.get("/exposures", params=p, headers=hd).json()
        exps += j["exposures"]
        if not j["has_more"]:
            break
        after = f"{exps[-1]['deployment_id']}/{exps[-1]['advisory_id']}"
    out["exposures"] = exps
    out["deployments"] = {d: http.get(f"/deployments/{d}", headers=hd).json() for d in ("d1", "d2", "d3")}
    return strip_eco(out)


def build_prefix(base, seed, days=14):
    rng = random.Random(seed)
    body = default_reset([
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [1, 4, 6]},
        {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": list(range(7))}])
    rec = Recorder(base, body)
    m = Model(body)
    # tokens rotated early so that history includes new tokens; the old ones must stay "held" (token_taken)
    r = rec.call("ops", "POST", "/tokens", {"team_id": "t1", "token": "t1-new", "day": 0})
    assert r.status_code in (200, 422), r.text
    if r.status_code == 200:
        rec.tokens["t1"] = "t1-new"
    r = rec.call("ops", "POST", "/tokens", {"role": "feed", "token": "feed-2", "day": 0})
    if r.status_code == 200:
        rec.tokens["feed"] = "feed-2"
    play_days(rec, m, rng, 0, days)
    return rec, m, rng, body


@pytest.mark.parametrize("seed", [11, 12, 13])
def test_import_stage1_export(stage1, seed):
    rec, m, rng, body = build_prefix(stage1.base, seed)
    assert any(x["status"] == 201 and x["path"] == "/plans" for x in rec.log)
    exp = httpx.get(f"{stage1.base}/_test/export", headers={}, timeout=10)
    assert exp.status_code == 200, exp.text[:200]
    doc = exp.json()
    before = snapshot(stage1.base, rec.tokens)

    w = World(base=None)                   # stage 2 under test; its own reset is replaced by the import
    r = w.http.post("/_test/import", json=doc)
    assert r.status_code == 204, (r.status_code, r.text[:300])

    # state is the same as stage 1 had (ecosystem "plain" being the new field)
    after = snapshot(lib.BASE, rec.tokens)
    assert after == before
    # every completed response (successes and refusals) is repeated exactly as it was
    for e in rec.log:
        h = {"Authorization": f"Bearer {rec.tokens[e['role']]}", "Idempotency-Key": e["key"]}
        r = w.http.post(e["path"], json=e["body"], headers=h)
        assert r.status_code == e["status"], (e["path"], e["body"], r.status_code, r.text[:200], e["json"])
        assert r.json() == e["json"], (e["path"], r.json(), e["json"])
    # state still equal: the repeats changed nothing
    assert snapshot(lib.BASE, rec.tokens) == before
    # same key, different body: still a reuse
    e = rec.log[0]
    h = {"Authorization": f"Bearer {rec.tokens[e['role']]}", "Idempotency-Key": e["key"]}
    other = {**e["body"], "day": e["body"]["day"] + 1}
    r = w.http.post(e["path"], json=other, headers=h)
    assert r.status_code == 409 and code(r) == "idempotency_key_reuse"
    # tokens: the rotated ones act, the replaced ones are unknown
    assert w.http.get("/summary", headers={"Authorization": "Bearer ops-tok"}).status_code == 200
    assert w.http.get("/deployments/d1", headers={"Authorization": f"Bearer {rec.tokens['t1']}"}).status_code == 200
    if rec.tokens["t1"] != TEAM_TOK["t1"]:
        assert w.http.get("/deployments/d1", headers={"Authorization": f"Bearer {TEAM_TOK['t1']}"}).status_code == 401
        r = w.ops.post("/tokens", {"team_id": "t1", "token": TEAM_TOK["t1"], "day": 99})
        assert r.status_code == 409 and code(r) == "token_taken"
    # the quarter is where the export left it: planned days stay planned, earlier days are stale
    last = max(x["body"]["day"] for x in rec.log if x["path"] == "/plans" and x["status"] == 201)
    w.ops.bearer = OPS
    w.ops = Caller(OPS, w.http)
    rr = w.ops.post("/plans", {"day": last, "slots": 3})
    assert rr.status_code == 409 and code(rr) == "already_planned"
    rr = w.ops.post("/plans", {"day": last - 1, "slots": 3})
    assert rr.status_code == 409 and code(rr) == "stale_time"
    # the quarter continues: identical new inputs on stage 1 and on stage 2 give identical visible state ...
    for svc_base, tok in ((stage1.base, rec.tokens), (lib.BASE, rec.tokens)):
        h = {"Idempotency-Key": "cont-1"}
        c = httpx.Client(base_url=svc_base, timeout=10)
        d = last + 1
        assert c.post("/releases", json={"package": "libz", "version": "8.0.0", "day": d},
                      headers={"Authorization": f"Bearer {tok['feed']}", **h}).status_code == 201
        assert c.post("/advisories", json={"advisory_id": "ZNEW", "package": "libz", "day": d, "severity": 95,
                                           "likelihood": 5, "ranges": [{"introduced": None, "fixed": "8.0.0"}]},
                      headers={"Authorization": f"Bearer {tok['feed']}", "Idempotency-Key": "cont-2"}).status_code == 201
    assert snapshot(lib.BASE, rec.tokens) == snapshot(stage1.base, rec.tokens)
    # ... and the next plans are legal under the stage-1 rules (plain world) on stage 2
    m2 = Model(body)
    for e in rec.log:      # replay accepted operations into a fresh model
        if e["status"] not in (200, 201):
            continue
        b, p = e["body"], e["path"]
        if p == "/releases":
            m2.release(b["package"], b["version"], b["day"])
        elif p == "/advisories":
            m2.advise(b["advisory_id"], b["package"], b["ranges"], b["severity"], b["likelihood"], b["day"])
        elif p.endswith("/exploited"):
            m2.flag(p.split("/")[2], b["day"])
        elif p.endswith("/scans"):
            m2.scan(p.split("/")[2], b["packages"], b["day"])
        elif p.endswith("/changes"):
            m2.change(p.split("/")[2], b["day"], b.get("criticality"), b.get("windows"))
        elif p == "/plans":
            m2.commit_plan(b["day"])
    m2.release("libz", "8.0.0", last + 1)
    m2.advise("ZNEW", "libz", [{"introduced": None, "fixed": "8.0.0"}], 95, 5, last + 1)
    for d in range(last + 1, last + 8):
        rr = w.ops.post("/plans", {"day": d, "slots": 3})
        assert rr.status_code == 201, rr.text
        ups = [{k: v for k, v in u.items() if k != "ecosystem"} for u in rr.json()["plan"]["upgrades"]]
        assert not m2.check_plan(d, 3, ups), (d, ups)
        m2.commit_plan(d)


def test_import_unrecognised_documents_change_nothing(stage1):
    rec, m, rng, body = build_prefix(stage1.base, 21, days=4)
    doc = httpx.get(f"{stage1.base}/_test/export", timeout=10).json()
    w = World()
    assert w.release("keepme", "1.0.0", 0).status_code == 201
    before = w.http.get("/_test/export").json()
    for bad in ({}, [], "x", 5, None, {"teams": []}, {"version": 1}, {**doc, "day": "x"} if "day" in doc else {"zz": 1}):
        r = w.http.post("/_test/import", json=bad)
        assert r.status_code == 422 and code(r) == "validation_failed", (bad, r.status_code)
    r = w.http.post("/_test/import", content=b"{not json", headers={"Content-Type": "application/json"})
    assert r.status_code == 422
    assert w.http.get("/_test/export").json() == before
    assert w.release("keepme", "1.0.0", 0).status_code == 409
