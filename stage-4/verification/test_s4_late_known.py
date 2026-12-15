"""R4/R5/R6 (stage 4): late scans, the moment model, `known`."""
import pytest

from lib4 import *

R12 = [{"introduced": "1.0.0", "fixed": "1.2.0"}]


def libz_world(sev=50, ad_day=0):
    w = basic()
    expect(w.advise("A1", ranges=R12, sev=sev, day=ad_day), 201)
    return w


def bump(w, day):
    """raise the highest accepted day with a harmless release"""
    expect(w.release("pad", f"{day}.0.0", day), 201)


# ------------------------------------------------------------------ window of late scans
def test_late_scan_window_boundary():
    w = libz_world()
    bump(w, 20)
    expect(w.scan("d1", {"libz": "1.0.0"}, 5), 409, "stale_time")
    expect(w.scan("d1", {"libz": "1.0.0"}, 0), 409, "stale_time")
    expect(w.scan("d1", {"libz": "1.0.0"}, 6), 200)
    expect(w.scan("d1", {"libz": "1.0.0"}, 19), 200)
    expect(w.scan("d1", {"libz": "1.0.0"}, 20), 200)
    assert w.summary()["day"] == 20


def test_late_scan_does_not_raise_or_lower_highest_day():
    w = libz_world()
    bump(w, 20)
    expect(w.scan("d1", {"libz": "1.0.0"}, 8), 200)
    assert w.summary()["day"] == 20
    expect(w.release("libz", "5.0.0", 19), 409, "stale_time")      # highest is still 20
    expect(w.release("libz", "5.0.0", 20), 201)
    expect(w.scan("d2", {"libz": "1.0.0"}, 21), 200)               # raises it
    expect(w.release("libz", "5.1.0", 20), 409, "stale_time")


def test_late_window_moves_with_highest_day():
    w = libz_world()
    bump(w, 20)
    expect(w.scan("d2", {"libz": "1.0.0"}, 21), 200)
    expect(w.scan("d1", {"libz": "1.0.0"}, 6), 409, "stale_time")
    expect(w.scan("d1", {"libz": "1.0.0"}, 7), 200)
    assert w.summary()["day"] == 21


def test_window_at_small_highest_days():
    w = libz_world()
    bump(w, 14)
    expect(w.scan("d1", {"libz": "1.0.0"}, 0), 200)
    bump(w, 15)
    expect(w.scan("d1", {"libz": "1.0.0"}, 0), 409, "stale_time")
    expect(w.scan("d1", {"libz": "1.0.0"}, 1), 200)


@pytest.mark.parametrize("what", ["release", "advisory", "flag", "amend", "withdraw", "change", "plan", "freeze",
                                  "accept", "yank", "token"])
def test_every_other_request_keeps_the_stale_rule_even_inside_14(what):
    w = libz_world()
    expect(w.scan("d1", {"libz": "1.0.0"}, 1), 200)
    bump(w, 20)
    d = 19
    calls = {
        "release": lambda: w.release("libz", "7.0.0", d),
        "advisory": lambda: w.advise("A9", day=d),
        "flag": lambda: w.flag("A1", d),
        "amend": lambda: amend(w, "A1", d, sev=3),
        "withdraw": lambda: withdraw(w, "A1", d),
        "change": lambda: w.change("d1", d, criticality=4),
        "plan": lambda: w.plan(d, 3),
        "freeze": lambda: w.freeze("d1", 25, 26, d),
        "accept": lambda: accept(w, "d1", "A1", 30, d),
        "yank": lambda: w.yank("libz", "1.3.0", d),
        "token": lambda: w.ops.post("/tokens", {"team_id": "t1", "token": "newtok-x", "day": d}),
    }
    expect(calls[what](), 409, "stale_time")
    # unchanged: state is intact and a day-20 call works
    assert len(expo(w)) == 1


# ------------------------------------------------------------------ the moment model
def test_late_first_scan_opens_exposure_on_scan_day():
    w = libz_world()
    bump(w, 20)
    expect(w.scan("d1", {"libz": "1.0.0"}, 8), 200)
    e = expo(w)
    assert [(x["deployment_id"], x["opened_day"], x["fix_by"], x["version"]) for x in e] == [("d1", 8, 98, "1.0.0")]
    assert [x["opened_day"] for x in expo(w, as_of=8)] == [8]
    assert expo(w, as_of=7) == []
    assert summ(w, as_of=7)["open_exposures"] == 0
    d = w.deployment("d1")
    assert d["last_scan_day"] == 8


def test_late_scan_pulls_opened_day_earlier_when_continuous():
    w = libz_world()
    expect(w.scan("d1", {"libz": "1.0.0"}, 10), 200)
    bump(w, 12)
    expect(w.scan("d1", {"libz": "1.1.0"}, 6), 200)           # d1 ran 1.1.0 from 6 (also vulnerable), 1.0.0 from 10
    e = expo(w)[0]
    assert (e["opened_day"], e["version"], e["fix_by"]) == (6, "1.0.0", 96)
    assert expo(w, as_of=6)[0]["version"] == "1.1.0"
    assert expo(w, as_of=9)[0]["version"] == "1.1.0"
    assert expo(w, as_of=10)[0]["version"] == "1.0.0"
    assert w.deployment("d1")["last_scan_day"] == 10
    assert w.deployment("d1")["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]


def test_late_scan_in_the_middle_closes_exposure_early():
    w = libz_world()
    expect(w.scan("d1", {"libz": "1.0.0"}, 2), 200)
    expect(w.scan("d1", {"libz": "1.0.0"}, 10), 200)
    bump(w, 12)
    expect(w.scan("d1", {"libz": "1.2.0"}, 5), 200)           # fixed from 5 .. then 10 vulnerable again
    e = expo(w)
    assert [(x["opened_day"], x["version"]) for x in e] == [(10, "1.0.0")]      # a new exposure from day 10
    assert [x["opened_day"] for x in expo(w, as_of=3)] == [2]
    assert expo(w, as_of=5) == [] and expo(w, as_of=9) == []
    assert [x["opened_day"] for x in expo(w, as_of=10)] == [10]


def test_late_scan_closes_exposure_for_good():
    w = libz_world()
    expect(w.scan("d1", {"libz": "1.0.0"}, 2), 200)
    bump(w, 12)
    expect(w.scan("d1", {"libz": "1.2.0"}, 9), 200)
    # the scan of day 9 is the later one; d1 has been vulnerable days 2..8 and fixed from 9
    assert expo(w) == []
    assert [x["opened_day"] for x in expo(w, as_of=8)] == [2]
    assert expo(w, as_of=9) == []
    assert summ(w)["open_exposures"] == 0
    assert w.deployment("d1")["last_scan_day"] == 9


def test_late_scan_older_than_all_scans_changes_nothing_after_the_later_scan():
    w = libz_world()
    expect(w.scan("d1", {"libz": "1.2.0"}, 10), 200)
    bump(w, 12)
    expect(w.scan("d1", {"libz": "1.0.0"}, 4), 200)           # vulnerable days 4..9 only
    assert expo(w) == []
    assert [x["opened_day"] for x in expo(w, as_of=4)] == [4]
    assert [x["opened_day"] for x in expo(w, as_of=9)] == [4]
    assert expo(w, as_of=10) == []
    assert w.deployment("d1")["last_scan_day"] == 10
    assert w.deployment("d1")["packages"][0]["version"] == "1.2.0"


def test_same_day_scans_order_by_acceptance():
    w = libz_world()
    expect(w.scan("d1", {"libz": "1.0.0"}, 3), 200)
    expect(w.scan("d1", {"libz": "1.2.0"}, 3), 200)
    assert expo(w) == []
    assert expo(w, as_of=3) == []
    expect(w.scan("d1", {"libz": "1.0.0"}, 3), 200)
    assert [x["opened_day"] for x in expo(w)] == [3]
    # same-day late scan: accepted after, so later in moment order, wins
    bump(w, 10)
    expect(w.scan("d1", {"libz": "1.2.0"}, 3), 200)
    assert expo(w) == []
    assert expo(w, as_of=3) == []


def test_late_scan_same_day_as_highest_and_acceptance_tie_order():
    w = libz_world()
    bump(w, 7)
    expect(w.scan("d1", {"libz": "1.0.0"}, 7), 200)
    expect(w.scan("d1", {"libz": "1.2.0"}, 7), 200)
    assert expo(w) == []
    expect(w.scan("d1", {"libz": "1.0.0"}, 5), 200)                # earlier day: older in moment order
    assert expo(w) == []
    assert [x["opened_day"] for x in expo(w, as_of=6)] == [5]


def test_last_scan_day_is_highest_scan_day():
    w = libz_world()
    expect(w.scan("d1", {"libz": "1.0.0"}, 9), 200)
    bump(w, 12)
    for day in (5, 8):
        expect(w.scan("d1", {"libz": "1.0.0"}, day), 200)
        assert w.deployment("d1")["last_scan_day"] == 9
    expect(w.scan("d1", {"libz": "1.0.0"}, 11), 200)
    assert w.deployment("d1")["last_scan_day"] == 11
    expect(w.scan("d1", {"libz": "1.0.0"}, 12), 200)
    assert w.deployment("d1")["last_scan_day"] == 12


def test_scan_validation_precedes_stale_and_stale_precedes_unknown_release():
    w = libz_world()
    bump(w, 30)
    expect(w.scan("d1", {"libz": "9.9.9"}, 1), 409, "stale_time")          # beyond the window: stale before state
    expect(w.scan("d1", {"libz": "9.9.9"}, 20), 409, "unknown_release")    # inside it: state
    expect(w.scanner.post("/deployments/d1/scans", {"day": 1, "packages": [{"package": "libz", "version": "x"}]}),
           422, "validation_failed")
    expect(w.scanner.post("/deployments/zz/scans", {"day": 20, "packages": []}), 404, "not_found")
    assert expo(w) == []


def test_late_scan_replays_and_retried_after_it_became_stale():
    w = libz_world()
    bump(w, 10)
    k = key()
    r1 = expect(w.scan("d1", {"libz": "1.0.0"}, 4, k=k), 200)
    bump(w, 30)
    r2 = expect(w.scan("d1", {"libz": "1.0.0"}, 4, k=k), 200)
    assert r1.json() == r2.json()
    expect(w.scan("d1", {"libz": "1.0.0"}, 4, k=key()), 409, "stale_time")
    expect(w.scan("d1", {"libz": "1.1.0"}, 4, k=k), 409, "idempotency_key_reuse")
    assert len(expo(w, as_of=29)) == 1 and len(expo(w)) == 1


def test_failed_late_scan_changes_nothing():
    w = libz_world()
    bump(w, 10)
    expect(w.scan("d1", {"libz": "1.0.0"}, 4), 200)
    before = (expo(w), w.deployment("d1"))
    expect(w.scan("d1", {"libz": "9.9.9"}, 5), 409, "unknown_release")
    expect(w.scan("d1", {"libz": "1.2.0"}, -1), 422, "validation_failed")
    assert (expo(w), w.deployment("d1")) == before


def test_late_scan_then_advisory_amendment_and_withdrawal_interleaved():
    """the scan day sits between the advisory's moments"""
    w = libz_world()
    expect(amend(w, "A1", 4, ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}]), 200)     # 1.1.0 no longer covered
    expect(amend(w, "A1", 8, ranges=R12), 200)                                              # covered again from 8
    bump(w, 12)
    expect(w.scan("d1", {"libz": "1.1.0"}, 6), 200)                                          # late: sits in the gap
    e = expo(w)
    assert [x["opened_day"] for x in e] == [8]
    assert expo(w, as_of=7) == []
    assert [x["opened_day"] for x in expo(w, as_of=8)] == [8]
    expect(w.scan("d2", {"libz": "1.1.0"}, 3), 200)                                          # before the gap
    k = keyed(expo(w))
    assert k[("d2", "A1")]["opened_day"] == 8              # open 3..3, closed by the amendment of day 4, new from 8
    assert expo(w, as_of=4, deployment_id="d2") == []
    assert [x["opened_day"] for x in expo(w, as_of=3, deployment_id="d2")] == [3]


def test_late_scan_before_publication_of_advisory_opens_at_publication():
    w = basic()
    expect(w.advise("A1", ranges=R12, sev=50, day=8), 201)
    bump(w, 12)
    expect(w.scan("d1", {"libz": "1.0.0"}, 3), 200)
    assert [x["opened_day"] for x in expo(w)] == [8]
    assert expo(w, as_of=7) == []


def test_late_scan_after_exposure_acceptance_keeps_it():
    w = libz_world()
    expect(w.scan("d1", {"libz": "1.0.0"}, 10), 200)
    expect(accept(w, "d1", "A1", 40, 10), 201)
    expect(w.scan("d1", {"libz": "1.0.0"}, 8), 200)               # late: exposure now opened 8
    e = expo(w)[0]
    assert e["opened_day"] == 8 and e["accepted_until"] == 40


def test_no_change_scan_keeps_everything():
    """R8: a failed upgrade yields scans with no change; they must be harmless"""
    w = libz_world()
    expect(w.scan("d1", {"libz": "1.0.0"}, 1), 200)
    first = expo(w)
    for day in (2, 5, 9):
        expect(w.scan("d1", {"libz": "1.0.0"}, day), 200)
    assert expo(w) == first
    assert w.deployment("d1")["last_scan_day"] == 9
    assert [x["opened_day"] for x in expo(w, as_of=3)] == [1]


def test_exposures_late_scan_other_deployments_unaffected_and_paging():
    w = libz_world()
    for d in ("d1", "d2", "d3"):
        expect(w.scan(d, {"libz": "1.0.0"}, 3), 200)
    bump(w, 12)
    expect(w.scan("d2", {"libz": "1.2.0"}, 6), 200)
    assert [x["deployment_id"] for x in expo(w)] == ["d1", "d3"]
    assert [x["deployment_id"] for x in expo(w, as_of=5)] == ["d1", "d2", "d3"]
    r = w.ops.get("/exposures", params={"as_of": 5, "limit": 1, "after": "d1/A1"})
    expect(r, 200)
    assert [x["deployment_id"] for x in r.json()["exposures"]] == ["d2"] and r.json()["has_more"] is True
    assert [x["deployment_id"] for x in expo(w, caller=w.teams["t1"], as_of=5)] == ["d1", "d3"]


def test_deployment_as_of_with_late_scan():
    w = libz_world()
    expect(w.scan("d1", {"libz": "1.0.0"}, 5), 200)
    expect(w.scan("d1", {"libz": "1.2.0"}, 10), 200)
    bump(w, 12)
    expect(w.scan("d1", {"libz": "1.1.0"}, 8), 200)
    for a, (v, lsd) in {4: (None, None), 5: ("1.0.0", 5), 7: ("1.0.0", 5), 8: ("1.1.0", 8), 9: ("1.1.0", 8),
                        10: ("1.2.0", 10), 12: ("1.2.0", 10)}.items():
        r = getdep(w, "d1", as_of=a)
        expect(r, 200)
        d = r.json()["deployment"]
        assert d["last_scan_day"] == lsd, a
        assert [p["version"] for p in d["packages"]] == ([v] if v else []), a


# ------------------------------------------------------------------ known
def known_story():
    w = libz_world()
    expect(w.scan("d1", {"libz": "1.0.0"}, 2), 200)               # S1
    bump(w, 10)                                                    # R2: highest 10
    expect(w.scan("d2", {"libz": "1.0.0"}, 4), 200)               # S2 late
    expect(w.scan("d1", {"libz": "1.2.0"}, 6), 200)               # S3 late: closes d1 at 6
    return w


def ids(rows):
    return [(x["deployment_id"], x["opened_day"]) for x in rows]


def test_known_story_baseline():
    w = known_story()
    assert ids(expo(w)) == [("d2", 4)]
    assert ids(expo(w, as_of=5)) == [("d1", 2), ("d2", 4)]
    assert ids(expo(w, as_of=6)) == [("d2", 4)]


def test_known_hides_late_scans_accepted_after_the_first_later_day():
    w = known_story()
    # known=3: only requests before the day-10 release: release, advisory, scan S1
    assert ids(expo(w, as_of=3, known=3)) == [("d1", 2)]
    assert ids(expo(w, as_of=3, known=5)) == [("d1", 2)]
    assert ids(expo(w, as_of=5, known=9)) == [("d1", 2)]
    assert ids(expo(w, as_of=6, known=9)) == [("d1", 2)]               # S3 not yet known
    assert ids(expo(w, as_of=5, known=10)) == [("d1", 2), ("d2", 4)]   # everything
    assert ids(expo(w, as_of=6, known=10)) == [("d2", 4)]
    assert ids(expo(w, as_of=6, known=10)) == ids(expo(w, as_of=6))
    assert ids(expo(w, as_of=0, known=0)) == []


def test_known_summary_matches():
    w = known_story()
    assert summ(w, as_of=6, known=9) == {"day": 6, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 50}
    assert summ(w, as_of=6, known=10) == {"day": 6, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 5 * 50}
    assert summ(w, as_of=6) == summ(w, as_of=6, known=10)
    assert summ(w, as_of=3, known=3) == {"day": 3, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 150}


def test_known_equal_to_highest_is_the_same_as_without():
    w = known_story()
    for a in range(0, 11):
        assert expo(w, as_of=a, known=10) == expo(w, as_of=a)
        assert summ(w, as_of=a, known=10) == summ(w, as_of=a)


def test_known_for_team_and_filters_and_paging():
    w = known_story()
    r = w.teams["t1"].get("/exposures", params={"as_of": 6, "known": 9})
    expect(r, 200)
    assert ids(r.json()["exposures"]) == [("d1", 2)]
    r = w.teams["t2"].get("/exposures", params={"as_of": 6, "known": 9})
    expect(r, 200)
    assert r.json()["exposures"] == []
    r = w.ops.get("/exposures", params={"as_of": 5, "known": 10, "limit": 1})
    assert ids(r.json()["exposures"]) == [("d1", 2)] and r.json()["has_more"] is True
    r = w.ops.get("/exposures", params={"as_of": 5, "known": 10, "deployment_id": "d2"})
    assert ids(r.json()["exposures"]) == [("d2", 4)]
    expect(w.ops.get("/exposures", params={"as_of": 5, "known": 10, "deployment_id": "zz"}), 404, "not_found")


@pytest.mark.parametrize("params", [
    {"known": 5},                                       # known without as_of
    {"as_of": 6, "known": 5},                           # known < as_of
    {"as_of": 3, "known": 11},                          # known > highest
    {"as_of": 3, "known": -1}, {"as_of": 3, "known": "x"}, {"as_of": 3, "known": ""}, {"as_of": 3, "known": 4.5},
    {"as_of": 3, "known": "1e1"}, {"as_of": 3, "known": " 5"}, {"as_of": 3, "known": "05x"},
    {"as_of": 11, "known": 11}, {"as_of": 11, "known": 10}, {"as_of": -1, "known": 5}, {"as_of": "x", "known": 5},
    {"as_of": 3, "known": 5, "limit": 0}, {"as_of": 3, "known": 5, "after": "x"},
])
def test_known_validation_422(params):
    w = known_story()
    for path in ("/exposures", "/summary"):
        if path == "/summary" and ("limit" in params or "after" in params):
            continue
        r = w.ops.get(path, params=params)
        expect(r, 422, "validation_failed")


def test_known_equals_as_of_and_highest_boundaries_ok():
    w = known_story()
    expect(w.ops.get("/exposures", params={"as_of": 10, "known": 10}), 200)
    expect(w.ops.get("/exposures", params={"as_of": 0, "known": 0}), 200)
    expect(w.ops.get("/summary", params={"as_of": 10, "known": 10}), 200)


def test_known_with_repeated_parameter_is_not_crashing():
    w = known_story()
    r = w.ops.get("/exposures?as_of=3&known=3&known=4")
    assert r.status_code in (200, 422)


def test_known_does_not_depend_on_unrelated_late_scan_order():
    """late scan with day == known accepted after a later-day request is hidden, one accepted before is shown"""
    w = libz_world()
    expect(w.scan("d1", {"libz": "1.0.0"}, 9), 200)               # day 9 first
    bump(w, 10)
    expect(w.scan("d2", {"libz": "1.0.0"}, 9), 200)               # day-9 scan accepted after day 10 request
    assert ids(expo(w, as_of=9, known=9)) == [("d1", 9)]
    assert ids(expo(w, as_of=9, known=10)) == [("d1", 9), ("d2", 9)]
    assert ids(expo(w, as_of=9)) == [("d1", 9), ("d2", 9)]


def test_known_tracks_amendments_withdrawals_and_acceptances_as_requests():
    w = libz_world(sev=95)
    expect(w.scan("d1", {"libz": "1.0.0"}, 1), 200)               # fix_by 8
    expect(accept(w, "d1", "A1", 30, 5), 201)
    expect(amend(w, "A1", 7, sev=10), 200)
    expect(withdraw(w, "A1", 9), 200)
    expect(w.scan("d2", {"libz": "1.0.0"}, 8), 200)               # late scan after withdrawal (12-? highest 9; 8 ok)
    assert ids(expo(w)) == []
    assert ids(expo(w, as_of=8)) == [("d1", 1), ("d2", 8)]
    assert ids(expo(w, as_of=8, known=8)) == [("d1", 1)]
    assert ids(expo(w, as_of=8, known=9)) == [("d1", 1), ("d2", 8)]
    r = {x["deployment_id"]: x for x in expo(w, as_of=8, known=9)}
    assert r["d1"]["accepted_until"] == 30 and r["d1"]["fix_by"] == 1 + 180 and r["d1"]["overdue"] is False
    assert r["d2"]["accepted_until"] is None and r["d2"]["fix_by"] == 8 + 180
    r2 = {x["deployment_id"]: x for x in expo(w, as_of=4, known=9)}
    assert r2["d1"]["accepted_until"] is None and r2["d1"]["fix_by"] == 1 + 7


def test_known_precedence_after_as_of_and_other_params():
    w = known_story()
    # as_of invalid wins whatever known is; still 422
    expect(w.ops.get("/exposures", params={"as_of": 99, "known": 5}), 422, "validation_failed")
    # unknown query params are not a known-related issue; 'known' of exactly highest while as_of is within
    expect(w.ops.get("/exposures", params={"as_of": 1, "known": 10, "limit": 500}), 200)


def test_advisory_published_after_scan_opens_exposure_on_publication_day():
    """no rescan needed: rule 2 starts to hold at the advisory's publication"""
    for pub in (2, 8):
        w = basic()
        expect(w.scan("d1", {"libz": "1.0.0"}, 1), 200)
        expect(w.advise("A1", ranges=R12, sev=50, day=pub), 201)
        assert [x["opened_day"] for x in expo(w)] == [pub]
        assert w.summary()["open_exposures"] == 1


def test_known_excludes_flags_accepted_after_the_first_later_day():
    """a flag accepted after a request with day > known is not part of the known view, whatever its `since`"""
    w = basic()
    expect(w.advise("A1", ranges=R12, sev=50, day=0), 201)
    expect(w.scan("d1", {"libz": "1.0.0"}, 1), 200)
    bump(w, 5)
    expect(flag_since(w, "A1", 6, 4), 200)                       # accepted after the first request with day > 5? no: day 6
    for a, k in ((4, 4), (4, 5), (5, 5), (3, 5)):
        assert [x["exploited"] for x in expo(w, as_of=a, known=k)] == [False], (a, k)
        assert summ(w, as_of=a, known=k)["risk"] == 150 and summ(w, as_of=a, known=k)["exploited_open"] == 0, (a, k)
    for a, k in ((4, 6), (5, 6), (4, 5 + 1)):
        assert [x["exploited"] for x in expo(w, as_of=a, known=k)] == [True], (a, k)
    assert [x["exploited"] for x in expo(w, as_of=3)] == [False]
    assert [x["exploited"] for x in expo(w, as_of=4)] == [True]
