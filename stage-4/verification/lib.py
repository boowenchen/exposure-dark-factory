"""Shared helpers for the independent Exposure stage-2 black-box suite.

Target: EXPOSURE_URL (default http://127.0.0.1:8080).  Nothing here imports product code.
Tokens are synthetic and at most 16 characters.
"""
from __future__ import annotations

import os
import uuid

import httpx

BASE = os.environ.get("EXPOSURE_URL", "http://127.0.0.1:8080").rstrip("/")
FEED, SCAN, OPS = "feed-tok", "scan-tok", "ops-tok"
TEAM_TOK = {"t1": "tt-t1", "t2": "tt-t2", "t3": "tt-t3"}
ECOS = ("plain", "wren", "heron", "crane")


def key() -> str:
    return uuid.uuid4().hex


class Caller:
    def __init__(self, token, http=None):
        self.bearer = token
        self.http = http or httpx.Client(base_url=BASE, timeout=5.0)

    def req(self, method, path, body=None, k=..., raw=None, headers=None, params=None, as_=...):
        h = dict(headers or {})
        tok = self.bearer if as_ is ... else as_
        if tok is not None:
            h["Authorization"] = f"Bearer {tok}"
        if method == "POST" and k is ...:
            k = key()
        if k is not None and k is not ...:
            h["Idempotency-Key"] = k
        kw = {"headers": h}
        if raw is not None:
            kw["content"] = raw
            h.setdefault("Content-Type", "application/json")
        elif body is not None:
            kw["json"] = body
        if params:
            kw["params"] = params
        return self.http.request(method, path, **kw)

    def get(self, path, **kw):
        return self.req("GET", path, **kw)

    def post(self, path, body=None, **kw):
        return self.req("POST", path, body, **kw)


def default_reset(deps=None, teams=("t1", "t2")):
    deps = deps if deps is not None else [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [1, 4]},
        {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6]},
    ]
    return {"teams": [{"team_id": t, "token": TEAM_TOK[t]} for t in teams],
            "deployments": deps, "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}


def eco_kw(eco):
    """body fragment: omit the field for None"""
    return {} if eco is None else {"ecosystem": eco}


class World:
    """A reset service with a client per role."""

    def __init__(self, body=None, base=None):
        self.http = httpx.Client(base_url=base or BASE, timeout=10.0)
        self.body = body or default_reset()
        self.reset(self.body)
        self.feed = Caller(FEED, self.http)
        self.scanner = Caller(SCAN, self.http)
        self.ops = Caller(OPS, self.http)
        self.anon = Caller(None, self.http)
        self.teams = {t["team_id"]: Caller(t["token"], self.http) for t in self.body["teams"]}

    def reset(self, body):
        r = self.http.post("/_test/reset", json=body)
        assert r.status_code == 204, (r.status_code, r.text[:300])

    def release(self, pkg, ver, day=0, eco=None, **kw):
        return self.feed.post("/releases", {"package": pkg, "version": ver, "day": day, **eco_kw(eco)}, **kw)

    def advise(self, aid, pkg="libz", ranges=None, sev=50, lik=100, day=0, eco=None, **kw):
        ranges = ranges if ranges is not None else [{"introduced": "1.0.0", "fixed": "1.2.0"}]
        return self.feed.post("/advisories", {"advisory_id": aid, "package": pkg, "ranges": ranges,
                                              "severity": sev, "likelihood": lik, "day": day,
                                              **eco_kw(eco)}, **kw)

    def flag(self, aid, day=0, **kw):
        return self.feed.post(f"/advisories/{aid}/exploited", {"day": day}, **kw)

    def yank(self, pkg, ver, day=0, eco=None, **kw):
        return self.feed.post("/yanks", {"package": pkg, "version": ver, "day": day, **eco_kw(eco)}, **kw)

    def freeze(self, dep, frm, until, day=0, caller=None, **kw):
        return (caller or self.ops).post("/freezes", {"deployment_id": dep, "from": frm, "until": until,
                                                      "day": day}, **kw)

    def scan(self, dep, pkgs, day=0, **kw):
        """pkgs: list of dicts, or dict {pkg: ver} (plain), or dict {(eco,pkg): ver}"""
        if isinstance(pkgs, dict):
            out = []
            for p, v in pkgs.items():
                if isinstance(p, tuple):
                    out.append({"ecosystem": p[0], "package": p[1], "version": v})
                else:
                    out.append({"package": p, "version": v})
            pkgs = out
        return self.scanner.post(f"/deployments/{dep}/scans", {"day": day, "packages": pkgs}, **kw)

    def plan(self, day=0, slots=1, **kw):
        return self.ops.post("/plans", {"day": day, "slots": slots}, **kw)

    def change(self, dep, day=0, **fields):
        return self.ops.post(f"/deployments/{dep}/changes", {"day": day, **fields})

    def exposures(self, **params):
        return self.ops.get("/exposures", params=params)

    def all_exposures(self, caller=None, page=7, **params):
        caller = caller or self.ops
        out, after = [], None
        for _ in range(10000):
            p = {"limit": page, **params}
            if after:
                p["after"] = after
            r = caller.get("/exposures", params=p)
            assert r.status_code == 200, r.text
            j = r.json()
            out += [{k: v for k, v in e.items() if not (k == "accepted_until" and v is None)}
                    for e in j["exposures"]]      # stage 4: null accepted_until dropped for old model comparisons
            if not j["has_more"]:
                return out
            last = j["exposures"][-1]
            after = f"{last['deployment_id']}/{last['advisory_id']}"
        raise AssertionError("pagination does not terminate")

    def summary(self):
        r = self.ops.get("/summary")
        assert r.status_code == 200, r.text
        return r.json()

    def deployment(self, dep):
        r = self.ops.get(f"/deployments/{dep}")
        assert r.status_code == 200, r.text
        return r.json()["deployment"]


def code(r):
    try:
        return r.json()["error"]["code"]
    except Exception:  # noqa: BLE001
        return f"<no error envelope: {r.status_code} {r.text[:80]!r}>"


def expect(r, status, err=None):
    assert r.status_code == status and (err is None or code(r) == err), \
        f"expected {status} {err}, got {r.status_code} {r.text[:300]}"
    if err is not None:
        j = r.json()
        assert set(j) == {"error"} and set(j["error"]) >= {"code", "message"}, j
    return r
