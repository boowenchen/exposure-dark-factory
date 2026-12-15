"""`via` for past days comes from the packages the deployment ran then, even after later releases,
late scans and amendments (guards a per-day memo that caches finished rows)."""
from lib import *
from lib3 import rel, rq


def via_at(w, dep, adv, **p):
    rows = w.all_exposures(**p)
    got = [r for r in rows if r["deployment_id"] == dep and r["advisory_id"] == adv]
    return got[0]["via"] if got else None


def test_via_for_past_days_survives_later_releases_late_scans_and_amendments():
    w = World()
    dep = w.body["deployments"][0]["deployment_id"]
    for v in ("1.0.0", "1.3.0"):
        expect(rel(w, "libz", v, 0), 201)
    expect(rel(w, "app", "1.0.0", 0, requires=[rq("libz", "1.0.0", "1.2.0")]), 201)
    expect(w.advise("ZV1", pkg="libz", sev=60, day=0), 201)
    expect(w.scan(dep, {"app": "1.0.0", "libz": "1.0.0"}, 3), 200)
    assert via_at(w, dep, "ZV1", as_of=3) == ["app"]
    # later: a release that stops requiring libz, then a scan that runs it
    expect(rel(w, "app", "1.1.0", 8), 201)
    expect(w.scan(dep, {"app": "1.1.0", "libz": "1.0.0"}, 9), 200)
    for a, want in ((3, ["app"]), (5, ["app"]), (8, ["app"]), (9, ["libz"])):
        assert via_at(w, dep, "ZV1", as_of=a) == want, a
    # a late scan back at day 6 now runs the later release: days 6..8 change, days before 6 do not
    expect(w.scan(dep, {"app": "1.1.0", "libz": "1.0.0"}, 6), 200)
    for a, want in ((3, ["app"]), (5, ["app"]), (6, ["libz"]), (8, ["libz"]), (9, ["libz"])):
        assert via_at(w, dep, "ZV1", as_of=a) == want, a
    # an amendment at a later day leaves earlier days alone
    expect(w.advise("ZV2", pkg="app", sev=30, day=9, ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}]), 201)
    for a, want in ((3, ["app"]), (6, ["libz"]), (9, ["libz"])):
        assert via_at(w, dep, "ZV1", as_of=a) == want, a
    assert via_at(w, dep, "ZV2", as_of=9) == ["app"]
    assert via_at(w, dep, "ZV2", as_of=8) is None


def test_via_for_past_days_when_a_later_release_adds_requires():
    w = World()
    dep = w.body["deployments"][0]["deployment_id"]
    for v in ("1.0.0", "1.3.0"):
        expect(rel(w, "libz", v, 0), 201)
    expect(rel(w, "app", "1.0.0", 0), 201)                       # no requirements: app and libz are both top-level
    expect(w.advise("ZV3", pkg="libz", sev=60, day=0), 201)
    expect(w.scan(dep, {"app": "1.0.0", "libz": "1.0.0"}, 3), 200)
    for a in (3,):
        assert via_at(w, dep, "ZV3", as_of=a) == ["libz"], a
    # a later release adds requires on libz, and a later scan runs it
    expect(rel(w, "app", "1.2.0", 12, requires=[rq("libz", "1.0.0", "1.2.0")]), 201)
    expect(w.scan(dep, {"app": "1.2.0", "libz": "1.0.0"}, 13), 200)
    for a, want in ((3, ["libz"]), (5, ["libz"]), (11, ["libz"]), (12, ["libz"]), (13, ["app"])):
        assert via_at(w, dep, "ZV3", as_of=a) == want, a
    # a late scan at day 11 running the new release changes days 11 and 12 only
    expect(w.scan(dep, {"app": "1.2.0", "libz": "1.0.0"}, 11), 200)
    for a, want in ((3, ["libz"]), (10, ["libz"]), (11, ["app"]), (12, ["app"]), (13, ["app"])):
        assert via_at(w, dep, "ZV3", as_of=a) == want, a
