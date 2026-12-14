"""R1 — §5 auth/roles, §4 check order."""
import pytest

from lib import *

REL = {"package": "libz", "version": "1.0.0", "day": 0}
ADV = {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.2.0"}],
       "severity": 10, "likelihood": 1, "day": 0}
ENDPOINTS = [  # method, path, body, allowed role set (success statuses vary, so we test refusals)
    ("POST", "/releases", REL, {"feed"}),
    ("POST", "/advisories", ADV, {"feed"}),
    ("POST", "/advisories/A1/exploited", {"day": 0}, {"feed"}),
    ("POST", "/deployments/d1/scans", {"day": 0, "packages": []}, {"scanner"}),
    ("POST", "/deployments/d1/changes", {"day": 0, "criticality": 2}, {"ops"}),
    ("POST", "/plans", {"day": 0, "slots": 1}, {"ops"}),
    ("POST", "/tokens", {"team_id": "t1", "token": "x-new", "day": 0}, {"ops"}),
    ("GET", "/advisories/A1", None, {"ops"}),
    ("GET", "/summary", None, {"ops"}),
    ("GET", "/exposures", None, {"ops", "team"}),
    ("GET", "/deployments/d1", None, {"ops", "team"}),
]


def callers(w):
    return {"feed": w.feed, "scanner": w.scanner, "ops": w.ops, "team": w.teams["t1"]}


@pytest.mark.parametrize("method,path,body,allowed", ENDPOINTS)
def test_unauthenticated_and_unknown_token(w, method, path, body, allowed):
    expect(w.anon.req(method, path, body), 401, "unauthenticated")
    expect(Caller("nope-nope", w.http).req(method, path, body), 401, "unauthenticated")
    # malformed scheme counts as missing/unknown
    r = w.http.request(method, path, json=body, headers={"Authorization": "Basic " + OPS,
                                                         "Idempotency-Key": key()})
    expect(r, 401, "unauthenticated")
    r = w.http.request(method, path, json=body, headers={"Authorization": OPS,
                                                         "Idempotency-Key": key()})
    expect(r, 401, "unauthenticated")


@pytest.mark.parametrize("method,path,body,allowed", ENDPOINTS)
def test_known_but_disallowed_is_403(w, method, path, body, allowed):
    for role, c in callers(w).items():
        if role in allowed:
            continue
        expect(c.req(method, path, body), 403, "forbidden")


def test_401_beats_everything(w):
    # unknown token + unknown path id + bad body + no key gives 401
    stranger = Caller("bogus", w.http)
    r = stranger.req("POST", "/deployments/nope/scans", {"zzz": 1}, k=None)
    expect(r, 401, "unauthenticated")


def test_403_beats_path_body_key_stale(w):
    w.release("libz", "1.0.0", day=30)  # highest day 30
    # wrong role + unknown deployment + invalid body + missing key + stale day
    expect(w.feed.req("POST", "/deployments/nope/scans", {"day": 1, "x": 1}, k=None), 403, "forbidden")
    expect(w.teams["t1"].req("GET", "/advisories/nope"), 403, "forbidden")
    expect(w.scanner.req("POST", "/advisories/nope/exploited", {"bad": 1}, k=None), 403, "forbidden")


def test_404_beats_body_key_stale(w):
    w.release("libz", "1.0.0", day=30)
    expect(w.scanner.req("POST", "/deployments/nope/scans", {"bad": 1}, k=None), 404, "not_found")
    expect(w.scanner.post("/deployments/nope/scans", {"day": 1, "packages": []}), 404, "not_found")
    expect(w.feed.req("POST", "/advisories/nope/exploited", {"day": 1}), 404, "not_found")
    expect(w.ops.post("/deployments/nope/changes", {"day": 1, "criticality": 1}), 404, "not_found")
    expect(w.ops.get("/advisories/nope"), 404, "not_found")
    expect(w.ops.get("/deployments/nope"), 404, "not_found")


def test_body_beats_missing_key_and_stale(w):
    w.release("libz", "1.0.0", day=30)
    expect(w.feed.post("/releases", {"package": "BAD", "version": "1.0.0", "day": 1}), 422, "validation_failed")
    # missing key with valid body => 422 as well, but a stale day with missing key must be 422 (key checked first)
    expect(w.feed.req("POST", "/releases", {"package": "libz", "version": "2.0.0", "day": 1}, k=None),
           422, "validation_failed")


def test_repeated_key_reuse_beats_stale(w):
    k = key()
    expect(w.release("libz", "1.0.0", day=30, k=k), 201)
    # same key, different body, stale day => idempotency_key_reuse (key check precedes stale)
    expect(w.feed.post("/releases", {"package": "libz", "version": "1.1.0", "day": 1}, k=k), 409, "idempotency_key_reuse")


def test_stale_beats_state(w):
    w.release("libz", "1.0.0", day=30)
    expect(w.release("libz", "1.0.0", day=5), 409, "stale_time")        # not already_released
    expect(w.scan("d1", {"libz": "9.9.9"}, day=5), 409, "stale_time")    # not unknown_release
    expect(w.advise("A1", day=30), 201)
    expect(w.advise("A1", day=6), 409, "stale_time")                      # not already_exists
    expect(w.flag("A1", day=30), 200)
    expect(w.flag("A1", day=2), 409, "stale_time")                        # not already_exploited
    expect(w.plan(day=30, slots=1), 201)
    expect(w.plan(day=3, slots=1), 409, "stale_time")                     # not already_planned


def test_team_scoping_404_not_403(w):
    expect(w.teams["t1"].get("/deployments/d1"), 200)
    expect(w.teams["t1"].get("/deployments/d2"), 404, "not_found")
    expect(w.teams["t2"].get("/deployments/d2"), 200)
    expect(w.teams["t2"].get("/deployments/d1"), 404, "not_found")
    expect(w.teams["t1"].get("/deployments/zzz"), 404, "not_found")
    expect(w.teams["t1"].get("/exposures", params={"deployment_id": "d2"}), 404, "not_found")
    expect(w.teams["t1"].get("/exposures", params={"deployment_id": "zzz"}), 404, "not_found")
    expect(w.ops.get("/exposures", params={"deployment_id": "zzz"}), 404, "not_found")


def test_role_beats_path_for_team_endpoints(w):
    # a known team token reading ops-only things is 403 even for unknown ids
    expect(w.teams["t1"].post("/plans", {"day": 0, "slots": 1}), 403, "forbidden")
    expect(w.teams["t1"].post("/deployments/zzz/scans", {"day": 0, "packages": []}), 403, "forbidden")


def test_ops_reads_everything(w):
    for d in ("d1", "d2", "d3"):
        expect(w.ops.get(f"/deployments/{d}"), 200)


def test_health_and_test_endpoints_need_no_token(w):
    expect(w.anon.get("/health"), 200)
    assert w.http.get("/_test/export").status_code == 200


def test_error_envelope_on_every_refusal(w):
    for r in (w.anon.get("/summary"), w.feed.get("/summary"), w.ops.get("/deployments/x")):
        j = r.json()
        assert list(j) == ["error"] and isinstance(j["error"]["code"], str) and isinstance(j["error"]["message"], str)
