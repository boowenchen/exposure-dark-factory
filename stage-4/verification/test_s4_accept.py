"""R7 (stage 4): acceptances."""
import pytest

from lib4 import *

R12 = [{"introduced": "1.0.0", "fixed": "1.2.0"}]


def acc_world(sev=50):
    """d1, d2, d3 all exposed to A1 from day 1"""
    w = basic()
    expect(w.advise("A1", ranges=R12, sev=sev, day=0), 201)
    for d in ("d1", "d2", "d3"):
        expect(w.scan(d, {"libz": "1.0.0"}, 1), 200)
    return w


def row(w, dep, **p):
    return keyed(expo(w, **p))[(dep, "A1")]


def test_every_exposure_record_carries_accepted_until_null_by_default():
    w = acc_world()
    for r in expo(w) + expo(w, as_of=1) + expo(w, caller=w.teams["t1"]):
        assert "accepted_until" in r and r["accepted_until"] is None


def test_201_shape_and_effects():
    w = acc_world()
    r = expect(accept(w, "d1", "A1", 40, 12), 201)
    assert r.json() == {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 12, "until": 40}}
    assert row(w, "d1")["accepted_until"] == 40
    assert row(w, "d2")["accepted_until"] is None


def test_accepted_exposure_is_not_overdue_and_weighs_nothing():
    w = acc_world(sev=95)                           # fix_by = 8
    expect(w.release("pad", "1.0.0", 9), 201)
    assert row(w, "d1")["overdue"] is True
    s0 = w.summary()
    assert s0["overdue"] == 3 and s0["risk"] == (3 + 5 + 1) * 95 * 5
    expect(accept(w, "d1", "A1", 30, 9), 201)
    r = row(w, "d1")
    assert r["overdue"] is False and r["accepted_until"] == 30 and r["fix_by"] == 8
    s = w.summary()
    assert s == {"day": 9, "open_exposures": 3, "overdue": 2, "exploited_open": 0, "risk": (5 + 1) * 95 * 5}


def test_accepted_exploited_exposure_still_counts_as_exploited_open_with_zero_weight():
    w = acc_world(sev=60)
    expect(w.flag("A1", 3), 200)
    expect(accept(w, "d2", "A1", 30, 3), 201)
    s = w.summary()
    assert s["exploited_open"] == 3 and s["open_exposures"] == 3
    assert s["risk"] == (3 + 1) * 60 * 10
    assert row(w, "d2")["exploited"] is True


def test_acceptance_ends_after_until_and_overdue_returns():
    w = acc_world(sev=95)                           # fix_by 8
    expect(accept(w, "d1", "A1", 10, 2), 201)
    expect(w.release("pad", "1.0.0", 10), 201)
    r = row(w, "d1")
    assert r["accepted_until"] == 10 and r["overdue"] is False
    expect(w.release("pad", "2.0.0", 11), 201)
    r = row(w, "d1")
    assert r["accepted_until"] is None and r["overdue"] is True
    assert w.summary()["risk"] == (3 + 5 + 1) * 95 * 5


def test_acceptance_window_as_of():
    w = acc_world()
    expect(w.release("pad", "1.0.0", 4), 201)
    expect(accept(w, "d1", "A1", 12, 5), 201)
    expect(w.release("pad", "2.0.0", 30), 201)
    got = {a: row(w, "d1", as_of=a)["accepted_until"] for a in (1, 4, 5, 6, 12, 13, 30)}
    assert got == {1: None, 4: None, 5: 12, 6: 12, 12: 12, 13: None, 30: None}
    # weights follow
    assert summ(w, as_of=4)["risk"] == (3 + 5 + 1) * 50
    assert summ(w, as_of=5)["risk"] == (5 + 1) * 50
    assert summ(w, as_of=12)["risk"] == (5 + 1) * 50
    assert summ(w, as_of=13)["risk"] == (3 + 5 + 1) * 50


def test_acceptance_from_equals_request_day_not_earlier():
    w = acc_world()
    expect(w.release("pad", "1.0.0", 9), 201)
    expect(accept(w, "d1", "A1", 40, 9), 201)
    assert row(w, "d1", as_of=8)["accepted_until"] is None
    assert row(w, "d1", as_of=9)["accepted_until"] == 40


def test_highest_until_among_covering_acceptances():
    w = acc_world()
    expect(accept(w, "d1", "A1", 40, 2), 201)
    expect(accept(w, "d1", "A1", 20, 3), 201)
    expect(accept(w, "d1", "A1", 25, 4), 201)
    expect(w.release("pad", "1.0.0", 30), 201)
    assert row(w, "d1")["accepted_until"] == 40
    assert row(w, "d1", as_of=3)["accepted_until"] == 40
    expect(w.release("pad", "2.0.0", 41), 201)
    assert row(w, "d1")["accepted_until"] is None


def test_gap_between_two_acceptances():
    w = acc_world()
    expect(accept(w, "d1", "A1", 5, 2), 201)
    expect(w.release("pad", "1.0.0", 9), 201)
    expect(accept(w, "d1", "A1", 20, 9), 201)
    got = {a: row(w, "d1", as_of=a)["accepted_until"] for a in (1, 2, 5, 6, 8, 9)}
    assert got == {1: None, 2: 5, 5: 5, 6: None, 8: None, 9: 20}


def test_acceptance_is_keyed_by_deployment_and_advisory_and_survives_reopening():
    w = acc_world()
    expect(accept(w, "d1", "A1", 50, 2), 201)
    expect(w.scan("d1", {"libz": "1.2.0"}, 3), 200)                  # closes
    assert [x["deployment_id"] for x in expo(w)] == ["d2", "d3"]
    expect(w.scan("d1", {"libz": "1.0.0"}, 6), 200)                  # a new exposure of the same pair
    r = row(w, "d1")
    assert r["opened_day"] == 6 and r["accepted_until"] == 50


def test_other_pairs_unaffected():
    w = basic()
    expect(w.advise("A1", ranges=R12, sev=50, day=0), 201)
    expect(w.advise("A2", ranges=R12, sev=60, day=0), 201)
    expect(w.scan("d1", {"libz": "1.0.0"}, 1), 200)
    expect(accept(w, "d1", "A1", 20, 1), 201)
    k = keyed(expo(w))
    assert k[("d1", "A1")]["accepted_until"] == 20 and k[("d1", "A2")]["accepted_until"] is None
    assert w.summary()["risk"] == 3 * 60


# ------------------------------------------------------------------ validation / auth
@pytest.mark.parametrize("body", [
    {}, {"deployment_id": "d1", "advisory_id": "A1", "until": 5},
    {"deployment_id": "d1", "advisory_id": "A1", "day": 5},
    {"deployment_id": "d1", "until": 5, "day": 5}, {"advisory_id": "A1", "until": 5, "day": 5},
    {"deployment_id": "d1", "advisory_id": "A1", "until": 4, "day": 5},           # until < day
    {"deployment_id": "d1", "advisory_id": "A1", "until": -1, "day": 5},
    {"deployment_id": "d1", "advisory_id": "A1", "until": "9", "day": 5},
    {"deployment_id": "d1", "advisory_id": "A1", "until": 9.5, "day": 5},
    {"deployment_id": "d1", "advisory_id": "A1", "until": True, "day": 5},
    {"deployment_id": "d1", "advisory_id": "A1", "until": None, "day": 5},
    {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": -1},
    {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": "5"},
    {"deployment_id": 1, "advisory_id": "A1", "until": 9, "day": 5},
    {"deployment_id": "d1", "advisory_id": 1, "until": 9, "day": 5},
    {"deployment_id": None, "advisory_id": "A1", "until": 9, "day": 5},
    {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 5, "from": 5},
    {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 5, "x": 1},
])
def test_validation_422(body):
    w = acc_world()
    expect(w.ops.post("/acceptances", body), 422, "validation_failed")
    assert row(w, "d1")["accepted_until"] is None


def test_malformed_bodies():
    w = acc_world()
    for raw in (b"", b"{", b"[]", b"null", b'"x"', b"1"):
        expect(w.ops.post("/acceptances", raw=raw), 422, "validation_failed")


def test_until_equals_day_ok_and_huge_until_exact():
    w = acc_world()
    expect(accept(w, "d1", "A1", 5, 5), 201)
    big = 10 ** 15 + 7
    r = expect(accept(w, "d2", "A1", big, 5), 201)
    assert r.json()["acceptance"]["until"] == big
    assert row(w, "d2")["accepted_until"] == big


def test_auth_and_ownership():
    w = acc_world()
    ok = {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 2}
    expect(w.anon.post("/acceptances", ok), 401, "unauthenticated")
    expect(w.ops.post("/acceptances", ok, as_="bogus"), 401, "unauthenticated")
    expect(w.feed.post("/acceptances", ok), 403, "forbidden")
    expect(w.scanner.post("/acceptances", ok), 403, "forbidden")
    expect(w.feed.post("/acceptances", {}), 403, "forbidden")                    # role before body
    # a team accepts only for its own deployments; others are not_found
    t1, t2 = w.teams["t1"], w.teams["t2"]
    expect(accept(w, "d2", "A1", 20, 2, caller=t1), 404, "not_found")
    expect(accept(w, "d1", "A1", 20, 2, caller=t2), 404, "not_found")
    expect(accept(w, "zz", "A1", 20, 2, caller=t1), 404, "not_found")
    expect(accept(w, "zz", "A1", 20, 2), 404, "not_found")
    expect(accept(w, "d1", "A1", 20, 2, caller=t1), 201)
    expect(accept(w, "d3", "A1", 20, 2, caller=t1), 201)
    expect(accept(w, "d2", "A1", 20, 2, caller=t2), 201)
    assert [x["accepted_until"] for x in expo(w)] == [20, 20, 20]
    # a team's refusal for another team's deployment does not reveal existence: same as unknown (404)
    r1 = accept(w, "d2", "ZZ", 20, 2, caller=t1)
    r2 = accept(w, "zz", "ZZ", 20, 2, caller=t1)
    assert (r1.status_code, code(r1)) == (r2.status_code, code(r2)) == (404, "not_found")


def test_validation_precedes_404_and_not_exposed():
    w = acc_world()
    expect(w.ops.post("/acceptances", {"deployment_id": "zz", "advisory_id": "A1", "until": 1, "day": 5}), 422,
           "validation_failed")
    expect(w.ops.post("/acceptances", {"deployment_id": "zz", "advisory_id": "A1", "day": 5}), 422, "validation_failed")


def test_key_required():
    w = acc_world()
    body = {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 2}
    expect(w.ops.post("/acceptances", body, k=None), 422, "validation_failed")
    expect(w.ops.post("/acceptances", body, k=""), 422, "validation_failed")
    expect(w.ops.post("/acceptances", body, k="k" * 201), 422, "validation_failed")
    assert row(w, "d1")["accepted_until"] is None


# ------------------------------------------------------------------ not_exposed
def test_not_exposed_cases():
    w = acc_world()
    expect(accept(w, "d1", "NOPE", 20, 2), 409, "not_exposed")                    # unknown advisory
    w2 = basic()
    expect(w2.advise("A1", ranges=R12, sev=50, day=0), 201)
    expect(accept(w2, "d1", "A1", 20, 0), 409, "not_exposed")                     # d1 runs nothing
    expect(w2.scan("d1", {"libz": "1.2.0"}, 1), 200)
    expect(accept(w2, "d1", "A1", 20, 1), 409, "not_exposed")                     # runs a fixed version
    expect(w2.scan("d1", {"libz": "1.0.0"}, 2), 200)
    expect(accept(w2, "d2", "A1", 20, 2), 409, "not_exposed")                     # other deployment not exposed
    expect(accept(w2, "d1", "A1", 20, 2), 201)
    expect(w2.scan("d1", {"libz": "1.2.0"}, 3), 200)                              # exposure closed
    expect(accept(w2, "d1", "A1", 20, 3), 409, "not_exposed")
    # a not_exposed refusal accepts nothing: reopening later does not find an acceptance of day 3
    expect(w2.scan("d1", {"libz": "1.0.0"}, 4), 200)
    assert expo(w2)[0]["accepted_until"] == 20                                     # (the accepted one of day 2)


def test_not_exposed_withdrawn_advisory_and_amended_away():
    w = acc_world()
    expect(amend(w, "A1", 2, ranges=[{"introduced": "1.1.0", "fixed": "1.2.0"}]), 200)
    expect(accept(w, "d1", "A1", 20, 2), 409, "not_exposed")
    expect(amend(w, "A1", 3, ranges=R12), 200)
    expect(accept(w, "d1", "A1", 20, 3), 201)
    expect(withdraw(w, "A1", 4), 200)
    expect(accept(w, "d2", "A1", 20, 4), 409, "not_exposed")


def test_not_exposed_isolated_from_exposed_in_past_only():
    """exposed only in the past (a later scan fixed it) is not exposed now"""
    w = acc_world()
    expect(w.scan("d2", {"libz": "1.2.0"}, 5), 200)
    expect(accept(w, "d2", "A1", 20, 5), 409, "not_exposed")


def test_stale_time_precedes_state_checks_and_idempotency_repeat_precedes_stale():
    w = acc_world()
    expect(w.release("pad", "1.0.0", 10), 201)
    expect(accept(w, "d1", "A1", 20, 5), 409, "stale_time")
    expect(accept(w, "d1", "NOPE", 20, 5), 409, "stale_time")
    k = key()
    r1 = expect(accept(w, "d1", "A1", 20, 10, k=k), 201)
    expect(w.release("pad", "2.0.0", 20), 201)
    r2 = expect(accept(w, "d1", "A1", 20, 10, k=k), 201)
    assert r1.json() == r2.json()
    assert accept(w, "d1", "A1", 20, 10, k=key()).status_code == 409
    expect(accept(w, "d1", "A1", 21, 10, k=k), 409, "idempotency_key_reuse")


def test_repeat_recognised_even_after_the_exposure_closed():
    w = acc_world()
    k = key()
    r1 = expect(accept(w, "d1", "A1", 20, 2, k=k), 201)
    expect(w.scan("d1", {"libz": "1.2.0"}, 3), 200)
    r2 = expect(accept(w, "d1", "A1", 20, 2, k=k), 201)
    assert r1.json() == r2.json()


def test_refusal_is_replayed():
    w = acc_world()
    k = key()
    r1 = expect(accept(w, "d1", "NOPE", 20, 2, k=k), 409, "not_exposed")
    expect(w.advise("NOPE", ranges=R12, sev=50, day=2), 201)                      # now exposed
    r2 = accept(w, "d1", "NOPE", 20, 2, k=k)
    assert (r2.status_code, r2.json()) == (r1.status_code, r1.json())
    expect(accept(w, "d1", "NOPE", 20, 2), 201)


def test_idempotency_scoped_to_caller_not_token():
    w = acc_world()
    k = key()
    t1 = w.teams["t1"]
    r1 = expect(accept(w, "d1", "A1", 20, 2, caller=t1, k=k), 201)
    expect(w.ops.post("/tokens", {"team_id": "t1", "token": "t1-new-tok", "day": 2}), 200)
    t1b = Caller("t1-new-tok", w.http)
    r2 = expect(accept(w, "d1", "A1", 20, 2, caller=t1b, k=k), 201)
    assert r1.json() == r2.json()
    # another caller (ops) with the same key and the same body is a different caller's key space
    r3 = accept(w, "d1", "A1", 20, 2, k=k)
    assert r3.status_code == 201


def test_two_identical_acceptances_with_distinct_keys_are_harmless():
    w = acc_world()
    expect(accept(w, "d1", "A1", 20, 2), 201)
    expect(accept(w, "d1", "A1", 20, 2), 201)
    assert row(w, "d1")["accepted_until"] == 20


def test_acceptance_with_shorter_until_does_not_reduce():
    w = acc_world()
    expect(accept(w, "d1", "A1", 30, 2), 201)
    expect(accept(w, "d1", "A1", 5, 3), 201)
    assert row(w, "d1")["accepted_until"] == 30


# ------------------------------------------------------------------ interplay
def test_acceptance_and_amendment_fix_by_move_but_accepted_stays():
    w = acc_world(sev=50)
    expect(accept(w, "d1", "A1", 100, 2), 201)
    expect(amend(w, "A1", 3, sev=95), 200)
    expect(w.release("pad", "1.0.0", 20), 201)
    r = row(w, "d1")
    assert r["fix_by"] == 8 and r["overdue"] is False and r["accepted_until"] == 100
    assert row(w, "d2")["overdue"] is True


def test_team_sees_accepted_until_on_its_own_only():
    w = acc_world()
    expect(accept(w, "d1", "A1", 33, 2), 201)
    got = {r["deployment_id"]: r["accepted_until"] for r in expo(w, caller=w.teams["t1"])}
    assert got == {"d1": 33, "d3": None}
    got = {r["deployment_id"]: r["accepted_until"] for r in expo(w, caller=w.teams["t2"])}
    assert got == {"d2": None}


def test_plan_answers_with_accepted_exposures_open():
    """legality of what the service plans is judged by the model suites; here: it answers and names real deployments"""
    w = acc_world()
    for dep in ("d1", "d2", "d3"):
        expect(accept(w, dep, "A1", 40, 2), 201)
    p = expect(w.plan(3, 5), 201).json()["plan"]
    assert p["day"] == 3
    for u in p["upgrades"]:
        assert u["deployment_id"] in ("d1", "d3") and u["package"] == "libz"


def test_plan_after_acceptance_expired_still_closes_the_exposure():
    """d3 has every window; accepted through day 4, plan on day 5 with 1 slot must close something (rule 4)"""
    w = acc_world()
    for dep in ("d1", "d2", "d3"):
        expect(accept(w, dep, "A1", 4, 2), 201)
    p = expect(w.plan(5, 1), 201).json()["plan"]
    assert len(p["upgrades"]) == 1                      # d3 (window every day) or d2 (5 mod 7 = 5: no); only d3 can
    assert p["upgrades"][0]["deployment_id"] == "d3"
