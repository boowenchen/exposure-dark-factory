"""R6/R7 — `as_of` on /exposures, /summary and /deployments/{id}: explicit scenarios."""
import pytest

from lib3 import *


def story():
    """libz 1.0.0/1.1.0 (plain); advisory A1 (sev 80) published day 2; d1 scanned day 3 at 1.0.0;
    flagged exploited day 5; change d1 criticality 5 on day 6; d1 scan day 8 at 1.1.0; plan day 9."""
    w = World()
    expect(w.release("libz", "1.0.0", 0), 201)
    expect(w.release("libz", "1.1.0", 0), 201)
    expect(w.advise("A1", ranges=[{"introduced": None, "fixed": "1.1.0"}], sev=80, day=2), 201)
    expect(w.scan("d1", {"libz": "1.0.0"}, day=3), 200)
    expect(w.flag("A1", day=5), 200)
    expect(w.change("d1", 6, criticality=5), 200)
    expect(w.scan("d1", {"libz": "1.1.0"}, day=8), 200)
    expect(w.plan(9, 1), 201)
    return w


def sm(w, a):
    r = w.ops.get("/summary", params={"as_of": a})
    expect(r, 200)
    return r.json()


def test_summary_as_of_each_day():
    w = story()
    assert sm(w, 0) == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
    assert sm(w, 2)["open_exposures"] == 0           # d1 not yet running it
    assert sm(w, 3) == {"day": 3, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 80}
    assert sm(w, 4)["risk"] == 3 * 80
    assert sm(w, 5) == {"day": 5, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 3 * 80 * 10}
    assert sm(w, 6)["risk"] == 5 * 80 * 10           # change of day 6 applies from day 6
    assert sm(w, 7)["risk"] == 5 * 80 * 10
    assert sm(w, 8) == {"day": 8, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
    assert sm(w, 9)["open_exposures"] == 0
    assert w.summary() == sm(w, 9)


def test_overdue_is_relative_to_as_of_and_weights_use_that_day():
    w = World()
    expect(w.release("libz", "1.0.0", 0), 201)
    expect(w.advise("A1", ranges=[{"introduced": None, "fixed": None}], sev=95, day=0), 201)   # fix_by = open+7
    expect(w.scan("d1", {"libz": "1.0.0"}, day=1), 200)       # fix_by 8
    expect(w.scan("d2", {"libz": "1.0.0"}, day=2), 200)       # fix_by 9
    expect(w.flag("A1", day=8), 200)
    expect(w.release("libz", "1.0.1", 20), 201)
    for a, (n, od, ex, risk) in {1: (1, 0, 0, 3 * 95), 2: (2, 0, 0, 3 * 95 + 5 * 95), 8: (2, 0, 2, (3 + 5) * 95 * 10),
                                 9: (2, 1, 2, (3 * 5 + 5) * 95 * 10), 10: (2, 2, 2, (3 + 5) * 95 * 50), 20: (2, 2, 2, (3 + 5) * 95 * 50)}.items():
        assert sm(w, a) == {"day": a, "open_exposures": n, "overdue": od, "exploited_open": ex, "risk": risk}, a
    e = w.ops.get("/exposures", params={"as_of": 9}).json()["exposures"]
    assert [(x["deployment_id"], x["exploited"], x["overdue"]) for x in e] == [("d1", True, True), ("d2", True, False)]
    e = w.ops.get("/exposures", params={"as_of": 7}).json()["exposures"]
    assert [(x["deployment_id"], x["exploited"], x["overdue"]) for x in e] == [("d1", False, False), ("d2", False, False)]


def test_exposures_as_of_show_then_version_and_opened_day():
    w = World()
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        expect(w.release("libz", v, 0), 201)
    expect(w.advise("A1", ranges=[{"introduced": None, "fixed": "1.2.0"}], sev=50, day=0), 201)
    expect(w.scan("d1", {"libz": "1.0.0"}, day=1), 200)
    expect(w.scan("d1", {"libz": "1.1.0"}, day=3), 200)     # still exposed, new version, same exposure
    expect(w.scan("d1", {"libz": "1.2.0"}, day=5), 200)     # closed
    expect(w.scan("d1", {"libz": "1.0.0"}, day=7), 200)     # re-opened: new exposure
    got = {a: [(x["version"], x["opened_day"], x["fix_by"]) for x in w.ops.get("/exposures", params={"as_of": a}).json()["exposures"]]
           for a in range(0, 9 if False else 8)}
    assert got == {0: [], 1: [("1.0.0", 1, 91)], 2: [("1.0.0", 1, 91)], 3: [("1.1.0", 1, 91)], 4: [("1.1.0", 1, 91)],
                   5: [], 6: [], 7: [("1.0.0", 7, 97)]}


def test_exposure_filters_and_paging_apply_with_as_of():
    w = World()
    expect(w.release("libz", "1.0.0", 0), 201)
    expect(w.release("libz", "1.0.0", 0, eco="heron"), 201)
    for i in range(1, 4):
        expect(w.advise(f"A{i}", ranges=[{"introduced": None, "fixed": None}], sev=50, day=1), 201)
    expect(w.advise("H1", pkg="libz", eco="heron", ranges=[{"introduced": None, "fixed": None}], sev=50, day=1), 201)
    for d in ("d1", "d2", "d3"):
        expect(w.scan(d, {("plain", "libz"): "1.0.0", ("heron", "libz"): "1.0.0"}, day=2), 200)
    expect(w.scan("d2", [], day=4), 200)
    allv = w.all_exposures(as_of=3)
    assert len(allv) == 12 and [x["deployment_id"] for x in allv] == sorted(x["deployment_id"] for x in allv)
    assert len(w.all_exposures(as_of=4)) == 8
    assert w.all_exposures(as_of=3, page=1) == allv
    assert w.all_exposures(as_of=3, ecosystem="heron") == [x for x in allv if x["ecosystem"] == "heron"]
    assert w.all_exposures(as_of=3, deployment_id="d2") == [x for x in allv if x["deployment_id"] == "d2"]
    assert w.all_exposures(as_of=4, deployment_id="d2") == []
    r = w.ops.get("/exposures", params={"as_of": 3, "limit": 5}).json()
    assert len(r["exposures"]) == 5 and r["has_more"] is True
    r = w.ops.get("/exposures", params={"as_of": 3, "limit": 12}).json()
    assert r["has_more"] is False
    # teams: own deployments only
    d = [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
         {"deployment_id": "d2", "team_id": "t2", "criticality": 3, "windows": [0]}]
    w2 = World(default_reset(d))
    expect(w2.release("libz", "1.0.0", 0), 201)
    expect(w2.advise("A1", ranges=[{"introduced": None, "fixed": None}], sev=50, day=1), 201)
    for x in ("d1", "d2"):
        expect(w2.scan(x, {"libz": "1.0.0"}, day=2), 200)
    r = w2.teams["t2"].get("/exposures", params={"as_of": 2}).json()["exposures"]
    assert [x["deployment_id"] for x in r] == ["d2"]
    expect(w2.teams["t2"].get("/exposures", params={"as_of": 2, "deployment_id": "d1"}), 404, "not_found")
    expect(w2.teams["t2"].get("/summary", params={"as_of": 2}), 403, "forbidden")


BAD = ["-1", "x", "1.5", "true", "", "1e1", " 1", "1 ", "+1", "٣", "null", "NaN", "99999999999999999999999"]


@pytest.mark.parametrize("bad", BAD)
def test_bad_as_of_is_422_everywhere(bad):
    w = story()
    for path in ("/exposures", "/summary", "/deployments/d1"):
        expect(w.ops.get(path, params={"as_of": bad}), 422, "validation_failed")


def test_as_of_bounds():
    w = story()
    for path in ("/exposures", "/summary", "/deployments/d1"):
        expect(w.ops.get(path, params={"as_of": 9}), 200)
        expect(w.ops.get(path, params={"as_of": 0}), 200)
        expect(w.ops.get(path, params={"as_of": 10}), 422, "validation_failed")
    # highest accepted day rises only with 200/201: a refused request does not widen the range
    expect(rel(w, "libz", "9.9.9", 50, requires=[rq("libz")]), 422)
    expect(w.ops.get("/summary", params={"as_of": 10}), 422, "validation_failed")
    expect(w.release("libz", "1.0.0", 50), 409, "already_released")
    expect(w.ops.get("/summary", params={"as_of": 10}), 422, "validation_failed")
    expect(w.release("libz", "2.0.0", 12), 201)
    expect(w.ops.get("/summary", params={"as_of": 12}), 200)
    expect(w.ops.get("/summary", params={"as_of": 13}), 422, "validation_failed")
    # an as_of in a gap between event days is a valid day
    assert sm(w, 11)["day"] == 11


def test_fresh_reset_as_of_zero():
    w = World()
    assert sm(w, 0) == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
    expect(w.ops.get("/exposures", params={"as_of": 0}), 200)
    expect(w.ops.get("/exposures", params={"as_of": 1}), 422, "validation_failed")
    assert getdep(w, "d1", as_of=0).json()["deployment"]["last_scan_day"] is None


def test_check_order_limit_after_then_as_of_then_state():
    w = story()
    # all 422 validation_failed, so only combos with a different code can distinguish: auth first
    expect(w.anon.get("/exposures", params={"as_of": "x"}), 401, "unauthenticated")
    expect(w.anon.get("/summary", params={"as_of": "x"}), 401, "unauthenticated")
    expect(w.feed.get("/summary", params={"as_of": "x"}), 403, "forbidden")
    expect(w.feed.get("/exposures", params={"as_of": "x"}), 403, "forbidden")
    expect(w.ops.get("/exposures", params={"as_of": "x", "limit": 0}), 422, "validation_failed")
    expect(w.ops.get("/exposures", params={"as_of": "x", "after": "bad"}), 422, "validation_failed")
    expect(w.ops.get("/exposures", params={"as_of": 1, "limit": 0}), 422, "validation_failed")
    expect(w.ops.get("/exposures", params={"as_of": 1, "ecosystem": "nope"}), 422, "validation_failed")
    # path ids before the query
    expect(w.ops.get("/deployments/nope", params={"as_of": "x"}), 404, "not_found")
    expect(w.teams["t2"].get("/deployments/d1", params={"as_of": "x"}), 404, "not_found")
    expect(w.teams["t1"].get("/deployments/d1", params={"as_of": "x"}), 422, "validation_failed")
    expect(w.teams["t1"].get("/deployments/d1", params={"as_of": 3}), 200)


def test_duplicate_as_of_param_is_not_a_crash():
    w = story()
    r = w.ops.get("/summary?as_of=1&as_of=2")
    assert r.status_code in (200, 422), r.text      # unspecified: must be a clean response, not a 5xx


def test_deployment_as_of():
    w = World()
    expect(w.release("libz", "1.0.0", 0), 201)
    expect(w.release("libz", "1.1.0", 0), 201)
    expect(w.release("other", "1.0.0", 0), 201)
    expect(w.scan("d1", {"libz": "1.0.0", "other": "1.0.0"}, day=2), 200)
    expect(w.change("d1", 4, criticality=5, windows=[1, 2]), 200)
    expect(w.scan("d1", {"libz": "1.1.0"}, day=6), 200)
    expect(w.change("d1", 7, windows=[6]), 200)
    expect(w.release("libz", "1.2.0", 9), 201)

    def at(a):
        d = getdep(w, "d1", as_of=a).json()["deployment"]
        return d["criticality"], sorted(d["windows"]), [(p["package"], p["version"]) for p in d["packages"]], d["last_scan_day"]
    assert at(0) == (3, [0, 3], [], None)
    assert at(1) == (3, [0, 3], [], None)
    assert at(2) == (3, [0, 3], [("libz", "1.0.0"), ("other", "1.0.0")], 2)
    assert at(3) == (3, [0, 3], [("libz", "1.0.0"), ("other", "1.0.0")], 2)
    assert at(4) == (5, [1, 2], [("libz", "1.0.0"), ("other", "1.0.0")], 2)
    assert at(5) == (5, [1, 2], [("libz", "1.0.0"), ("other", "1.0.0")], 2)
    assert at(6) == (5, [1, 2], [("libz", "1.1.0")], 6)
    assert at(7) == (5, [6], [("libz", "1.1.0")], 6)
    assert at(9) == (5, [6], [("libz", "1.1.0")], 6)
    cur = getdep(w, "d1").json()["deployment"]
    assert getdep(w, "d1", as_of=9).json()["deployment"] == cur
    # untouched deployment: no scan ever
    d2 = getdep(w, "d2", as_of=9).json()["deployment"]
    assert d2["last_scan_day"] is None and d2["packages"] == [] and set(d2) == set(cur)


def test_same_day_events_are_all_included_and_later_days_excluded():
    w = World()
    expect(w.release("libz", "1.0.0", 3), 201)
    expect(w.advise("A1", ranges=[{"introduced": None, "fixed": None}], sev=40, day=3), 201)
    expect(w.scan("d1", {"libz": "1.0.0"}, day=3), 200)
    expect(w.flag("A1", day=3), 200)
    expect(w.change("d1", 3, criticality=2), 200)
    expect(w.scan("d2", {"libz": "1.0.0"}, day=4), 200)
    assert sm(w, 3) == {"day": 3, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 2 * 40 * 10}
    assert sm(w, 2) == {"day": 2, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
    assert sm(w, 4)["open_exposures"] == 2


def test_as_of_unaffected_by_idempotent_replays_and_refusals():
    w = story()
    before = {a: (sm(w, a), w.ops.get("/exposures", params={"as_of": a}).json()) for a in range(10)}
    k = key()
    body = {"day": 9, "slots": 3}
    r1 = w.ops.post("/plans", body, k=k)
    r2 = w.ops.post("/plans", body, k=k)
    assert r1.status_code == r2.status_code == 409 and r1.json() == r2.json()   # day 9 already planned
    expect(w.release("libz", "7.7.7", 1), 409, "stale_time")      # stage 4: a scan 8 days late is accepted, other requests are not
    expect(w.scan("d1", {"nope": "1.0.0"}, day=9), 409, "unknown_release")
    after = {a: (sm(w, a), w.ops.get("/exposures", params={"as_of": a}).json()) for a in range(10)}
    assert before == after
