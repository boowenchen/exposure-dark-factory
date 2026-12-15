"""R1/R2/R3 (stage 4): amendments, withdrawals, `since` on exploited flags."""
import pytest

from lib4 import *

R_FIX12 = [{"introduced": "1.0.0", "fixed": "1.2.0"}]
R_FIX13 = [{"introduced": "1.0.0", "fixed": "1.3.0"}]


def seeded(sev=50):
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=sev, lik=10, day=2), 201)
    return w


# ------------------------------------------------------------------ record shape
def test_record_always_carries_amended_and_withdrawn_day():
    w = basic()
    r = expect(w.advise("A1", ranges=R_FIX12, sev=50, day=1), 201)
    a = r.json()["advisory"]
    assert a["amended_day"] is None and a["withdrawn_day"] is None
    assert a["ranges"] == R_FIX12 and a["severity"] == 50 and a["published_day"] == 1 and a["exploited_day"] is None
    assert advisory(w, "A1") == a
    r = expect(amend(w, "A1", 3, sev=60), 200)
    a2 = r.json()["advisory"]
    assert set(a2) == set(a) and a2["amended_day"] == 3 and a2["withdrawn_day"] is None and a2["severity"] == 60
    assert a2["ranges"] == R_FIX12 and a2["published_day"] == 1 and a2["likelihood"] == a["likelihood"]
    r = expect(withdraw(w, "A1", 5), 200)
    a3 = r.json()["advisory"]
    assert a3["withdrawn_day"] == 5 and a3["amended_day"] == 3 and a3["severity"] == 60
    assert advisory(w, "A1") == a3


def test_amended_day_is_day_of_last_amendment_and_values_stick():
    w = seeded()
    expect(amend(w, "A1", 3, ranges=R_FIX13), 200)
    expect(amend(w, "A1", 4, sev=95), 200)
    a = advisory(w, "A1")
    assert a["amended_day"] == 4 and a["ranges"] == R_FIX13 and a["severity"] == 95
    expect(amend(w, "A1", 4, ranges=R_FIX12, sev=10), 200)       # same day again, both fields
    a = advisory(w, "A1")
    assert a["amended_day"] == 4 and a["ranges"] == R_FIX12 and a["severity"] == 10


def test_amend_same_values_is_ok_and_sets_amended_day():
    w = seeded()
    a = expect(amend(w, "A1", 3, sev=50, ranges=R_FIX12), 200).json()["advisory"]
    assert a["amended_day"] == 3


def test_amendment_ranges_replace_not_merge():
    w = seeded()
    two = [{"introduced": "1.2.0", "fixed": "1.3.0"}]
    expect(amend(w, "A1", 3, ranges=two), 200)
    assert advisory(w, "A1")["ranges"] == two


def test_amendment_keeps_range_text_as_given():
    w = seeded()
    nr = [{"introduced": None, "fixed": None}, {"introduced": "1.0.0", "fixed": "1.1.0"}]
    expect(amend(w, "A1", 3, ranges=nr), 200)
    assert advisory(w, "A1")["ranges"] == nr


# ------------------------------------------------------------------ validation
@pytest.mark.parametrize("body", [
    {"day": 3},                                           # neither ranges nor severity
    {"day": 3, "likelihood": 5},                          # unnamed field only
    {"day": 3, "severity": 5, "likelihood": 5},           # extra field
    {"day": 3, "severity": 101}, {"day": 3, "severity": -1}, {"day": 3, "severity": 5.5},
    {"day": 3, "severity": "5"}, {"day": 3, "severity": True}, {"day": 3, "severity": None},
    {"day": 3, "ranges": []}, {"day": 3, "ranges": None}, {"day": 3, "ranges": "x"},
    {"day": 3, "ranges": [{"introduced": "1.0.0", "fixed": "1.0.0"}]},
    {"day": 3, "ranges": [{"introduced": "1.1.0", "fixed": "1.0.0"}]},
    {"day": 3, "ranges": [{"introduced": "1.0", "fixed": None}]},
    {"day": 3, "ranges": [{"introduced": "01.0.0", "fixed": None}]},
    {"day": 3, "ranges": [{"introduced": None}]},
    {"day": 3, "ranges": [{"introduced": None, "fixed": None, "x": 1}]},
    {"day": 3, "ranges": [{"introduced": None, "fixed": None}] * 11},
    {"severity": 5}, {"day": -1, "severity": 5}, {"day": "3", "severity": 5}, 
    {"day": True, "severity": 5}, {"day": None, "severity": 5},
    {"day": 3, "severity": 5, "advisory_id": "A1"}, {"day": 3, "severity": 5, "package": "libz"},
    {"day": 3, "severity": 5, "ecosystem": "plain"},
])
def test_amendment_validation_422(body):
    w = seeded()
    expect(w.feed.post("/advisories/A1/amendments", body), 422, "validation_failed")
    assert advisory(w, "A1")["amended_day"] is None


def test_amendment_bad_bodies_422():
    w = seeded()
    for raw in (b"", b"{", b"[]", b"null", b"3", b'"x"'):
        expect(w.feed.post("/advisories/A1/amendments", raw=raw), 422, "validation_failed")


def test_amendment_range_in_wren_style_is_plain_only_for_plain_advisory():
    # an advisory in `plain` takes plain range text only
    w = seeded()
    expect(amend(w, "A1", 3, ranges=[{"introduced": "1.0.0-rc.1", "fixed": None}]), 422, "validation_failed")


def test_amendment_in_the_advisorys_ecosystem_order():
    w = World()
    expect(w.release("libz", "1.0", 0, eco="heron"), 201)
    expect(w.advise("H1", ranges=[{"introduced": "1.0", "fixed": "2.0"}], eco="heron", day=0), 201)
    expect(amend(w, "H1", 1, ranges=[{"introduced": "1!0", "fixed": None}]), 200)       # heron text
    expect(amend(w, "H1", 1, ranges=[{"introduced": "1.0.0-rc", "fixed": None}]), 422, "validation_failed")


# ------------------------------------------------------------------ auth / order
def test_amendment_auth_and_path_order():
    w = seeded()
    ok = {"day": 3, "severity": 7}
    expect(w.anon.post("/advisories/A1/amendments", ok), 401, "unauthenticated")
    expect(w.feed.post("/advisories/A1/amendments", ok, as_="nope"), 401, "unauthenticated")
    for c in (w.scanner, w.ops, w.teams["t1"]):
        expect(c.post("/advisories/A1/amendments", ok), 403, "forbidden")
        expect(c.post("/advisories/ZZ/amendments", ok), 403, "forbidden")             # role before path
        expect(c.post("/advisories/A1/withdrawal", {"day": 3}), 403, "forbidden")
    expect(w.feed.post("/advisories/ZZ/amendments", ok), 404, "not_found")
    expect(w.feed.post("/advisories/ZZ/amendments", {"day": 3}), 404, "not_found")    # path before body
    expect(w.feed.post("/advisories/ZZ/withdrawal", {"day": 3}), 404, "not_found")
    expect(w.feed.post("/advisories/ZZ/withdrawal", {}), 404, "not_found")
    assert advisory(w, "A1")["amended_day"] is None


def test_idempotency_key_required_for_amend_and_withdraw():
    w = seeded()
    expect(w.feed.post("/advisories/A1/amendments", {"day": 3, "severity": 7}, k=None), 422, "validation_failed")
    expect(w.feed.post("/advisories/A1/withdrawal", {"day": 3}, k=None), 422, "validation_failed")
    expect(w.feed.post("/advisories/A1/amendments", {"day": 3, "severity": 7}, k=""), 422, "validation_failed")
    expect(w.feed.post("/advisories/A1/amendments", {"day": 3, "severity": 7}, k="x" * 201), 422, "validation_failed")
    expect(w.feed.post("/advisories/A1/amendments", {"day": 3, "severity": 7}, k="x" * 200), 200)
    assert advisory(w, "A1")["amended_day"] == 3


def test_amend_idempotent_replay_exact_and_survives_later_state():
    w = seeded()
    k = key()
    r1 = expect(amend(w, "A1", 3, sev=77, k=k), 200)
    r2 = expect(amend(w, "A1", 3, sev=77, k=k), 200)
    assert r1.json() == r2.json()
    expect(amend(w, "A1", 3, sev=78, k=k), 409, "idempotency_key_reuse")
    expect(amend(w, "A1", 4, sev=77, k=k), 409, "idempotency_key_reuse")
    # same key on a different path
    expect(w.feed.post("/advisories/A1/withdrawal", {"day": 3}, k=k), 409, "idempotency_key_reuse")
    # later events make the day stale and the advisory withdrawn; the replay still answers the first response
    expect(w.release("libz", "9.0.0", 20), 201)
    expect(withdraw(w, "A1", 21), 200)
    r3 = expect(amend(w, "A1", 3, sev=77, k=k), 200)
    assert r3.json() == r1.json()
    assert advisory(w, "A1")["severity"] == 77 and advisory(w, "A1")["withdrawn_day"] == 21


def test_refused_amendment_is_replayed_too():
    w = seeded()
    k = key()
    r1 = expect(amend(w, "A1", 0, sev=5, k=k), 409, "stale_time")      # published day 2 -> highest 2
    expect(w.release("libz", "9.0.0", 0), 409, "stale_time")
    r2 = amend(w, "A1", 0, sev=5, k=k)
    assert (r2.status_code, r2.json()) == (r1.status_code, r1.json())


def test_amend_withdraw_flag_withdrawn_is_409_withdrawn():
    w = seeded()
    expect(withdraw(w, "A1", 3), 200)
    expect(amend(w, "A1", 3, sev=5), 409, "withdrawn")
    expect(amend(w, "A1", 4, ranges=R_FIX13), 409, "withdrawn")
    expect(withdraw(w, "A1", 4), 409, "withdrawn")
    expect(w.flag("A1", 4), 409, "withdrawn")
    expect(flag_since(w, "A1", 4, 3), 409, "withdrawn")
    a = advisory(w, "A1")
    assert a["withdrawn_day"] == 3 and a["amended_day"] is None and a["exploited_day"] is None
    # republishing the same id is still already_exists
    expect(w.advise("A1", day=5), 409, "already_exists")
    # the id stays gettable
    expect(w.ops.get("/advisories/A1"), 200)


def test_withdrawn_beats_nothing_before_it_in_the_order():
    """order: token, role, path, body, key, stale_time, state. withdrawn is state."""
    w = seeded()
    expect(withdraw(w, "A1", 3), 200)
    expect(w.release("libz", "9.0.0", 10), 201)
    expect(amend(w, "A1", 5, sev=5), 409, "stale_time")                       # stale before withdrawn
    expect(w.feed.post("/advisories/A1/amendments", {"day": 11}), 422, "validation_failed")   # body before state
    expect(w.feed.post("/advisories/A1/withdrawal", {"day": 11, "x": 1}), 422, "validation_failed")
    expect(w.feed.post("/advisories/A1/withdrawal", {"day": 5}), 409, "stale_time")
    expect(w.feed.post("/advisories/A1/exploited", {"day": 11, "since": 12}), 422, "validation_failed")
    expect(w.feed.post("/advisories/A1/exploited", {"day": 5}), 409, "stale_time")


def test_withdrawal_validation():
    w = seeded()
    for body in ({}, {"day": -1}, {"day": "3"}, {"day": 3.5}, {"day": 3, "severity": 5}, {"day": 3, "ranges": []},
                 {"day": None}, {"day": True}):
        expect(w.feed.post("/advisories/A1/withdrawal", body), 422, "validation_failed")
    expect(w.feed.post("/advisories/A1/withdrawal", raw=b"[]"), 422, "validation_failed")
    assert advisory(w, "A1")["withdrawn_day"] is None


def test_withdraw_stale_and_idempotent():
    w = seeded()                                    # highest 2
    expect(withdraw(w, "A1", 1), 409, "stale_time")
    k = key()
    r1 = expect(withdraw(w, "A1", 2, k=k), 200)
    r2 = expect(withdraw(w, "A1", 2, k=k), 200)
    assert r1.json() == r2.json()
    expect(withdraw(w, "A1", 3, k=k), 409, "idempotency_key_reuse")


def test_failed_requests_do_not_raise_highest_day():
    w = seeded()
    expect(withdraw(w, "ZZ", 50), 404, "not_found")
    expect(w.feed.post("/advisories/A1/amendments", {"day": 50}), 422, "validation_failed")
    expect(amend(w, "A1", 50, sev=5, k=None), 422, "validation_failed")
    expect(w.release("libz", "9.0.0", 3), 201)       # still ok: highest is 3 not 50


# ------------------------------------------------------------------ effects of amendment on exposures
def test_range_amendment_opens_exposure_on_the_amendment_day():
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=50, day=0), 201)
    expect(w.scan("d1", {"libz": "1.2.0"}, 1), 200)
    assert expo(w) == []
    expect(amend(w, "A1", 4, ranges=R_FIX13), 200)
    e = expo(w)
    assert [(x["deployment_id"], x["opened_day"], x["fix_by"], x["version"]) for x in e] == [("d1", 4, 4 + 90, "1.2.0")]
    assert expo(w, as_of=3) == []
    assert len(expo(w, as_of=4)) == 1
    assert w.summary()["open_exposures"] == 1


def test_range_amendment_closes_and_a_second_amendment_reopens_as_new_exposure():
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=50, day=0), 201)
    expect(w.scan("d1", {"libz": "1.0.0"}, 1), 200)
    assert expo(w)[0]["opened_day"] == 1
    expect(amend(w, "A1", 3, ranges=[{"introduced": "1.1.0", "fixed": "1.2.0"}]), 200)    # 1.0.0 no longer covered
    assert expo(w) == []
    assert [x["opened_day"] for x in expo(w, as_of=2)] == [1]
    assert expo(w, as_of=3) == []
    expect(amend(w, "A1", 6, ranges=R_FIX12), 200)
    e = expo(w)
    assert [x["opened_day"] for x in e] == [6]
    assert [x["opened_day"] for x in expo(w, as_of=5)] == []
    assert [x["opened_day"] for x in expo(w, as_of=2)] == [1]


def test_amendment_that_still_covers_keeps_opened_day_and_fix_by_follows_new_severity():
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=50, day=0), 201)      # 90 days
    expect(w.scan("d1", {"libz": "1.0.0"}, 1), 200)
    expect(amend(w, "A1", 5, ranges=R_FIX13, sev=95), 200)           # still covers; 7 days
    e = expo(w)[0]
    assert (e["opened_day"], e["fix_by"]) == (1, 8)
    assert e["overdue"] is False
    expect(w.release("libz", "9.0.0", 9), 201)                       # highest 9 > 8
    e = expo(w)[0]
    assert (e["opened_day"], e["fix_by"], e["overdue"]) == (1, 8, True)
    s = w.summary()
    assert s["overdue"] == 1 and s["risk"] == 3 * 95 * 5


def test_fix_by_uses_severity_on_the_day_read_for_as_of():
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=50, day=0), 201)       # 90 days
    expect(w.scan("d1", {"libz": "1.0.0"}, 1), 200)
    expect(amend(w, "A1", 6, sev=95), 200)                           # 7 days from 6 on
    expect(amend(w, "A1", 10, sev=10), 200)                          # 180 days from 10 on
    expect(w.release("libz", "9.0.0", 12), 201)
    got = {a: expo(w, as_of=a)[0] for a in (1, 5, 6, 8, 9, 10, 12)}
    assert got[1]["fix_by"] == 91 and got[5]["fix_by"] == 91
    assert got[6]["fix_by"] == 8 and got[9]["fix_by"] == 8
    assert got[10]["fix_by"] == 181 and got[12]["fix_by"] == 181
    assert [got[a]["overdue"] for a in (1, 5, 6, 8, 9, 10, 12)] == [False, False, False, False, True, False, False]
    # summary risk on those days uses that day's severity (and criticality 3)
    assert summ(w, as_of=5)["risk"] == 3 * 50
    assert summ(w, as_of=6)["risk"] == 3 * 95
    assert summ(w, as_of=9) == {"day": 9, "open_exposures": 1, "overdue": 1, "exploited_open": 0, "risk": 3 * 95 * 5}
    assert summ(w, as_of=10)["risk"] == 3 * 10
    assert w.summary()["risk"] == 3 * 10


@pytest.mark.parametrize("sev,days", [(100, 7), (90, 7), (89, 30), (70, 30), (69, 90), (40, 90), (39, 180), (0, 180)])
def test_amended_severity_bands_move_fix_by(sev, days):
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=45, day=0), 201)
    expect(w.scan("d1", {"libz": "1.0.0"}, 2), 200)
    expect(amend(w, "A1", 3, sev=sev), 200)
    assert expo(w)[0]["fix_by"] == 2 + days


def test_amendments_on_one_day_apply_in_acceptance_order():
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=50, day=0), 201)
    expect(w.scan("d1", {"libz": "1.0.0"}, 1), 200)
    expect(amend(w, "A1", 4, sev=95), 200)
    expect(amend(w, "A1", 4, sev=10), 200)
    assert expo(w)[0]["fix_by"] == 1 + 180
    assert expo(w, as_of=4)[0]["fix_by"] == 1 + 180           # end of day 4 = last accepted amendment of day 4
    assert expo(w, as_of=3)[0]["fix_by"] == 1 + 90


def test_amendment_on_publication_day_after_publication():
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=50, day=3), 201)
    expect(w.scan("d1", {"libz": "1.0.0"}, 3), 200)
    expect(amend(w, "A1", 3, sev=95), 200)
    assert expo(w)[0]["fix_by"] == 3 + 7
    assert expo(w, as_of=3)[0]["fix_by"] == 3 + 7


def test_amendment_with_both_ranges_and_severity_other_deployments_and_other_advisories_unaffected():
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=50, day=0), 201)
    expect(w.advise("A2", ranges=R_FIX12, sev=60, day=0), 201)
    expect(w.scan("d1", {"libz": "1.0.0"}, 1), 200)
    expect(w.scan("d2", {"libz": "1.2.0"}, 1), 200)
    expect(amend(w, "A1", 3, ranges=R_FIX13, sev=95), 200)
    k = keyed(expo(w))
    assert set(k) == {("d1", "A1"), ("d1", "A2"), ("d2", "A1")}
    assert k[("d1", "A1")]["fix_by"] == 1 + 7 and k[("d1", "A2")]["fix_by"] == 1 + 90
    assert k[("d2", "A1")]["opened_day"] == 3 and k[("d2", "A1")]["fix_by"] == 3 + 7


def test_amendment_after_deployment_scan_to_unrelated_package_noop():
    w = basic()
    expect(w.release("other", "1.0.0", 0), 201)
    expect(w.advise("A1", ranges=R_FIX12, sev=50, day=0), 201)
    expect(w.scan("d1", {"other": "1.0.0"}, 1), 200)
    expect(amend(w, "A1", 3, ranges=[{"introduced": None, "fixed": None}]), 200)
    assert expo(w) == []


def test_amend_then_flag_and_weights():
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=50, day=0), 201)
    expect(w.scan("d1", {"libz": "1.0.0"}, 1), 200)
    expect(amend(w, "A1", 2, sev=80), 200)
    expect(w.flag("A1", 3), 200)
    assert summ(w) == {"day": 3, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 3 * 80 * 10}
    assert summ(w, as_of=2)["risk"] == 3 * 80


def test_amendment_does_not_move_fix_by_of_other_advisories_via_scan_replays():
    """a later scan of the same version must not re-open the exposure"""
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=50, day=0), 201)
    expect(w.scan("d1", {"libz": "1.0.0"}, 1), 200)
    expect(amend(w, "A1", 3, sev=95), 200)
    expect(w.scan("d1", {"libz": "1.0.0"}, 5), 200)
    e = expo(w)[0]
    assert e["opened_day"] == 1 and e["fix_by"] == 8


# ------------------------------------------------------------------ withdrawal effects
def test_withdrawal_closes_all_exposures_and_history_keeps_them():
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=50, day=0), 201)
    expect(w.scan("d1", {"libz": "1.0.0"}, 1), 200)
    expect(w.scan("d2", {"libz": "1.1.0"}, 1), 200)
    assert len(expo(w)) == 2
    expect(withdraw(w, "A1", 4), 200)
    assert expo(w) == []
    assert summ(w) == {"day": 4, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
    assert len(expo(w, as_of=3)) == 2
    assert expo(w, as_of=4) == []
    assert summ(w, as_of=3)["risk"] == 3 * 50 + 5 * 50
    # a scan after withdrawal reporting the vulnerable version opens nothing
    expect(w.scan("d3", {"libz": "1.0.0"}, 5), 200)
    assert expo(w) == []
    # team views
    assert expo(w, caller=w.teams["t1"]) == []


def test_withdrawal_before_any_scan_and_later_amendment_refused():
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=50, day=0), 201)
    expect(withdraw(w, "A1", 1), 200)
    expect(w.scan("d1", {"libz": "1.0.0"}, 2), 200)
    assert expo(w) == [] and w.summary()["open_exposures"] == 0
    expect(amend(w, "A1", 3, ranges=[{"introduced": None, "fixed": None}]), 409, "withdrawn")
    assert expo(w) == []


def test_withdrawn_advisory_does_not_block_other_advisories_of_same_package():
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=50, day=0), 201)
    expect(w.advise("A2", ranges=R_FIX12, sev=60, day=0), 201)
    expect(w.scan("d1", {"libz": "1.0.0"}, 1), 200)
    expect(withdraw(w, "A1", 2), 200)
    assert [x["advisory_id"] for x in expo(w)] == ["A2"]
    assert [x["advisory_id"] for x in expo(w, as_of=1)] == ["A1", "A2"]


def test_late_scan_before_withdrawal_leaves_closed_exposure_in_history():
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=50, day=0), 201)
    expect(w.release("libz", "9.0.0", 5), 201)
    expect(withdraw(w, "A1", 5), 200)
    expect(w.scan("d1", {"libz": "1.0.0"}, 3), 200)             # late: covers days 3..4 only
    assert expo(w) == []
    assert [x["opened_day"] for x in expo(w, as_of=3)] == [3]
    assert [x["opened_day"] for x in expo(w, as_of=4)] == [3]
    assert expo(w, as_of=5) == []


def test_withdrawal_and_flag_since_precedence_with_flag_before():
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=50, day=0), 201)
    expect(w.flag("A1", 1), 200)
    expect(withdraw(w, "A1", 2), 200)
    expect(w.flag("A1", 3), 409)                       # withdrawn / already_exploited: both 409
    assert advisory(w, "A1")["exploited_day"] == 1


# ------------------------------------------------------------------ since
def test_since_sets_exploited_day():
    w = seeded()
    expect(w.release("libz", "9.0.0", 10), 201)
    a = expect(flag_since(w, "A1", 10, 4), 200).json()["advisory"]
    assert a["exploited_day"] == 4
    assert advisory(w, "A1")["exploited_day"] == 4


def test_flag_without_since_uses_flag_day():
    w = seeded()
    a = expect(w.flag("A1", 6), 200).json()["advisory"]
    assert a["exploited_day"] == 6


@pytest.mark.parametrize("since", [0, 2, 9])
def test_since_range_boundaries_ok(since):
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=50, day=0), 201)
    expect(w.release("libz", "9.0.0", 9), 201)
    a = expect(flag_since(w, "A1", 9, since), 200).json()["advisory"]
    assert a["exploited_day"] == since


@pytest.mark.parametrize("since", [10, 100, -1, "3", 3.5, True, False, [3], {"a": 1}, 10 ** 12, "", -(10 ** 9)])
def test_since_invalid_422(since):
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=50, day=0), 201)
    expect(w.release("libz", "9.0.0", 9), 201)
    expect(w.feed.post("/advisories/A1/exploited", {"day": 9, "since": since}), 422, "validation_failed")
    assert advisory(w, "A1")["exploited_day"] is None
    expect(w.flag("A1", 9), 200)                                   # the refusal did not flag


def test_since_extra_field_still_422():
    w = seeded()
    expect(w.feed.post("/advisories/A1/exploited", {"day": 3, "since": 2, "x": 1}), 422, "validation_failed")


def test_since_before_publication_409_and_precedence():
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=50, day=5), 201)
    expect(flag_since(w, "A1", 9, 4), 409, "before_publication")
    expect(flag_since(w, "A1", 9, 0), 409, "before_publication")
    assert advisory(w, "A1")["exploited_day"] is None
    expect(flag_since(w, "A1", 9, 5), 200)                         # since == published_day is fine
    expect(flag_since(w, "A1", 9, 6), 409, "already_exploited")
    # since > day is a validation error even though it is also after nothing
    w2 = basic()
    expect(w2.advise("A1", ranges=R_FIX12, sev=50, day=5), 201)
    expect(flag_since(w2, "A1", 9, 10), 422, "validation_failed")
    # validation before before_publication
    expect(flag_since(w2, "A1", 9, -1), 422, "validation_failed")
    # stale_time before before_publication
    expect(flag_since(w2, "A1", 4, 3), 409, "stale_time")


def test_before_publication_vs_already_exploited_order():
    """state checks: spec lists no order between already_exploited and before_publication"""
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=50, day=5), 201)
    expect(w.flag("A1", 6), 200)
    r = flag_since(w, "A1", 7, 2)
    assert r.status_code == 409 and code(r) in ("already_exploited", "before_publication")


def test_since_idempotent_replay_and_body_difference():
    w = seeded()
    k = key()
    r1 = expect(flag_since(w, "A1", 5, 3, k=k), 200)
    r2 = expect(flag_since(w, "A1", 5, 3, k=k), 200)
    assert r1.json() == r2.json() and r1.json()["advisory"]["exploited_day"] == 3
    expect(flag_since(w, "A1", 5, 4, k=k), 409, "idempotency_key_reuse")
    expect(w.feed.post("/advisories/A1/exploited", {"day": 5}, k=k), 409, "idempotency_key_reuse")


def test_since_changes_weights_and_history():
    w = basic()
    expect(w.advise("A1", ranges=R_FIX12, sev=50, day=0), 201)
    expect(w.scan("d1", {"libz": "1.0.0"}, 1), 200)
    expect(w.release("libz", "9.0.0", 10), 201)
    expect(flag_since(w, "A1", 10, 4), 200)
    assert [expo(w, as_of=a)[0]["exploited"] for a in (1, 3, 4, 7, 10)] == [False, False, True, True, True]
    assert [summ(w, as_of=a)["risk"] for a in (1, 3, 4, 10)] == [150, 150, 1500, 1500]
    assert [summ(w, as_of=a)["exploited_open"] for a in (3, 4)] == [0, 1]
    assert w.summary()["exploited_open"] == 1


def test_since_exploited_flag_still_409_if_flagged_before():
    w = seeded()
    expect(flag_since(w, "A1", 5, 3), 200)
    expect(flag_since(w, "A1", 6, 2), 409, "already_exploited")
    expect(w.flag("A1", 6), 409, "already_exploited")
    assert advisory(w, "A1")["exploited_day"] == 3


def test_flag_auth_unchanged_with_since():
    w = seeded()
    for c in (w.scanner, w.ops, w.teams["t1"]):
        expect(c.post("/advisories/A1/exploited", {"day": 3, "since": 2}), 403, "forbidden")
    expect(w.feed.post("/advisories/ZZ/exploited", {"day": 3, "since": 2}), 404, "not_found")


@pytest.mark.ambiguous
def test_since_null_is_not_an_integer():
    """ambiguous: `since: null` is read as 'anything else' -> 422 (a service may treat null as absent)"""
    w = seeded()
    r = w.feed.post("/advisories/A1/exploited", {"day": 3, "since": None})
    assert r.status_code in (200, 422)
