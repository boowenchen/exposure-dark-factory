"""R3 days, R4 releases/advisories, R8 tokens (rulings: both /tokens forms)."""
import pytest

from lib import *


def team_tok(w, team, new, day=0, **kw):
    return w.ops.post("/tokens", {"team_id": team, "token": new, "day": day}, **kw)


def test_team_token_form_and_envelope(w):
    r = expect(team_tok(w, "t1", "new-t1", day=12), 200)
    assert r.json() == {"token": {"team_id": "t1", "day": 12}}
    assert "new-t1" not in r.text
    expect(Caller("tt-t1", w.http).get("/deployments/d1"), 401, "unauthenticated")
    expect(Caller("new-t1", w.http).get("/deployments/d1"), 200)
    assert w.summary()["day"] == 12


@pytest.mark.parametrize("role", ["feed", "scanner"])
def test_role_form(w, role):
    r = expect(w.ops.post("/tokens", {"role": role, "token": "nr-" + role, "day": 0}), 200)
    assert "nr-" + role not in r.text
    assert r.json()["token"].get("day") == 0
    old = w.feed if role == "feed" else w.scanner
    expect(old.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}) if role == "feed"
           else old.post("/deployments/d1/scans", {"day": 0, "packages": []}), 401, "unauthenticated")
    new = Caller("nr-" + role, w.http)
    if role == "feed":
        expect(new.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}), 201)
        expect(new.get("/summary"), 403, "forbidden")
    else:
        expect(new.post("/deployments/d1/scans", {"day": 0, "packages": []}), 200)


def test_token_taken_ever_held(w):
    expect(team_tok(w, "t1", "n1"), 200)
    for held in ("tt-t1", "tt-t2", FEED, SCAN, OPS, "n1"):
        expect(team_tok(w, "t2", held), 409, "token_taken")
        expect(w.ops.post("/tokens", {"role": "feed", "token": held, "day": 0}), 409, "token_taken")
    # old token that was replaced stays taken
    expect(w.ops.post("/tokens", {"role": "feed", "token": "f2", "day": 0}), 200)
    expect(w.ops.post("/tokens", {"role": "scanner", "token": FEED, "day": 0}), 409, "token_taken")
    # even rotating onto its own current token
    expect(w.ops.post("/tokens", {"role": "feed", "token": "f2", "day": 0}), 409, "token_taken")


def test_token_validation_and_404(w):
    for body in ({}, {"team_id": "t1"}, {"token": "q", "day": 0}, {"team_id": "t1", "token": "q"},
                 {"team_id": "t1", "token": "", "day": 0}, {"team_id": "t1", "token": 5, "day": 0},
                 {"team_id": "t1", "token": "q", "day": 0, "x": 1},
                 {"role": "ops", "token": "q", "day": 0}, {"role": "team", "token": "q", "day": 0},
                 {"role": "x", "token": "q", "day": 0},
                 {"team_id": "t1", "role": "feed", "token": "q", "day": 0},
                 {"team_id": "t1", "token": "q", "day": -1}, {"team_id": 1, "token": "q", "day": 0}):
        expect(w.ops.post("/tokens", body), 422, "validation_failed")
    expect(team_tok(w, "nope", "q"), 404, "not_found")
    # unknown-team 404 comes after body validation and before key/stale
    w.release("libz", "1.0.0", day=9)
    # body-referenced team is a state lookup: stale_time first, then 404, then token_taken
    expect(team_tok(w, "nope", "q", day=1), 409, "stale_time")
    expect(team_tok(w, "nope", FEED, day=9), 404, "not_found")
    expect(team_tok(w, "t1", "q", day=1), 409, "stale_time")
    expect(team_tok(w, "t1", FEED, day=1), 409, "stale_time")   # stale before token_taken
    expect(team_tok(w, "t1", FEED, day=9), 409, "token_taken")


def test_tokens_failed_does_not_change_anything(w):
    expect(team_tok(w, "t1", OPS), 409, "token_taken")
    expect(Caller("tt-t1", w.http).get("/deployments/d1"), 200)


def test_new_token_keeps_idempotency_keys(w):
    k = key()
    r1 = expect(w.release("libz", "1.0.0", k=k), 201)
    expect(w.ops.post("/tokens", {"role": "feed", "token": "feed-new", "day": 0}), 200)
    new = Caller("feed-new", w.http)
    r2 = new.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, k=k)
    assert (r2.status_code, r2.json()) == (r1.status_code, r1.json())
    expect(new.post("/releases", {"package": "libz", "version": "1.0.1", "day": 0}, k=k), 409, "idempotency_key_reuse")


# --- days ---

def test_stale_time_and_highest_day(w):
    expect(w.release("libz", "1.0.0", day=10), 201)
    expect(w.release("libz", "1.0.1", day=9), 409, "stale_time")
    expect(w.release("libz", "1.0.1", day=10), 201)    # equal is fine
    assert w.summary()["day"] == 10
    # refusals do not raise the day
    expect(w.release("libz", "1.0.1", day=99), 409, "already_released")
    assert w.summary()["day"] == 10
    expect(w.feed.post("/releases", {"package": "libz", "version": "x", "day": 99}), 422)
    assert w.summary()["day"] == 10
    expect(w.scan("d1", {"libz": "7.7.7"}, day=99), 409, "unknown_release")
    assert w.summary()["day"] == 10
    expect(w.scanner.post("/deployments/zz/scans", {"day": 99, "packages": []}), 404)
    assert w.summary()["day"] == 10
    expect(w.flag("nope", day=99), 404)
    assert w.summary()["day"] == 10
    expect(w.plan(day=11, slots=1), 201)
    assert w.summary()["day"] == 11
    expect(w.plan(day=99, slots=1), 201)
    expect(w.plan(day=99, slots=1), 409, "already_planned")
    expect(w.release("libz", "1.0.2", day=98), 409, "stale_time")


def test_stale_applies_to_every_state_changer(w):
    w.release("libz", "1.0.0", day=20)
    w.advise("A1", day=20)
    for r in (w.release("libz", "9.0.0", day=19),
              w.advise("A2", day=19),
              w.flag("A1", day=19),
              w.scan("d1", [], day=5),            # stage 4: late only within 14 of 20
              w.change("d1", day=19, criticality=2),
              w.plan(day=19, slots=1),
              team_tok(w, "t1", "zz-9", day=19)):
        expect(r, 409, "stale_time")
    # nothing happened
    expect(w.ops.get("/advisories/A1"), 200)
    assert w.ops.get("/advisories/A1").json()["advisory"]["exploited_day"] is None
    expect(w.ops.get("/advisories/A2"), 404)
    assert w.ops.get("/deployments/d1").json()["deployment"]["last_scan_day"] is None
    assert w.ops.get("/deployments/d1").json()["deployment"]["criticality"] == 3


def test_reset_resets_day_and_everything(w):
    k = key()
    expect(w.release("libz", "1.0.0", day=30, k=k), 201)
    expect(w.ops.post("/tokens", {"role": "feed", "token": "gone-tok", "day": 30}), 200)
    w.reset(w.body)
    assert w.summary()["day"] == 0
    expect(w.release("libz", "1.0.0", day=0), 201)         # release gone
    expect(w.feed.post("/releases", {"package": "libz", "version": "2.0.0", "day": 0}, k=k), 201)  # key forgotten
    expect(team_tok(w, "t1", "gone-tok"), 200)               # ever-held set forgotten


# --- releases / advisories ---

def test_release_shape_and_conflicts(w):
    r = expect(w.release("libz", "1.2.0", day=3), 201)
    assert r.json() == {"release": {"ecosystem": "plain", "package": "libz", "version": "1.2.0", "day": 3, "requires": []}}
    expect(w.release("libz", "1.2.0", day=3), 409, "already_released")
    expect(w.release("libz", "1.2.0", day=7), 409, "already_released")
    expect(w.release("libq", "1.2.0", day=7), 201)
    expect(w.release("libz", "1.10.0", day=7), 201)
    expect(w.release("libz", "1.1.0", day=7), 201)   # older than highest released is fine


def test_advisory_shape_and_flow(w):
    ranges = [{"introduced": "1.0.0", "fixed": "1.2.0"}, {"introduced": None, "fixed": "0.5.0"}]
    r = expect(w.advise("A1", ranges=ranges, sev=75, lik=120, day=3), 201)
    want = {"advisory": {"advisory_id": "A1", "ecosystem": "plain", "package": "libz", "ranges": ranges, "severity": 75,
                         "likelihood": 120, "published_day": 3, "exploited_day": None,
                         "amended_day": None, "withdrawn_day": None}}
    assert r.json() == want
    expect(w.advise("A1", day=3), 409, "already_exists")
    expect(w.advise("A1", day=4, sev=1), 409, "already_exists")
    assert w.ops.get("/advisories/A1").json() == want
    r = expect(w.flag("A1", day=9), 200)
    want["advisory"]["exploited_day"] = 9
    assert r.json() == want
    expect(w.flag("A1", day=10), 409, "already_exploited")
    assert w.ops.get("/advisories/A1").json() == want
    assert w.summary()["day"] == 9    # 409 did not raise the day to 10


def test_advisory_for_unreleased_package_ok(w):
    expect(w.advise("A9", pkg="never-released"), 201)
