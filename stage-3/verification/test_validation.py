"""R2 — §3/§4 validation: strictness, versions, ranges, names, bounds."""
import pytest

from lib import *

BAD_VERSIONS = ["1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "1.2.-3", "+1.2.3", "1.2.3-rc1",
                "v1.2.3", " 1.2.3", "1.2.3 ", "1.2.3\n", "", "1..3", ".1.2", "1.2.", "1000000000.0.0",
                "0.1000000000.0", "0.0.1000000000", "a.b.c", "1.2.3e1", "1_0.0.0", "１.0.0", "0x1.0.0",
                None, 123, 1.5, True, [], {}, ["1.2.3"]]
GOOD_VERSIONS = ["0.0.0", "999999999.999999999.999999999", "10.20.30", "1.0.0"]
BAD_PKGS = ["", "A", "Lib", "-a", "a_b", "a.b", "a b", "a" * 65, "é", "a\n", None, 1, [], True]
GOOD_PKGS = ["a", "0", "a-", "0-9", "a" * 64, "libz", "a-b-c"]
BAD_IDS = ["", "a b", "a/b", "a" * 65, "é", "a\n", "a@b", None, 1, []]
GOOD_IDS = ["A", "a" * 64, "a.b:c-d_e", "0", "X:1", "1.2"]
BAD_DAYS = [-1, 1.5, "3", True, False, None, [], {}, 10 ** 30 if False else "0"]


@pytest.mark.parametrize("v", BAD_VERSIONS)
def test_release_bad_version(w, v):
    expect(w.feed.post("/releases", {"package": "libz", "version": v, "day": 0}), 422, "validation_failed")
    assert w.summary()["day"] == 0


@pytest.mark.parametrize("v", GOOD_VERSIONS)
def test_release_good_version(w, v):
    expect(w.release("libz", v), 201)


@pytest.mark.parametrize("p", BAD_PKGS)
def test_release_bad_package(w, p):
    expect(w.feed.post("/releases", {"package": p, "version": "1.0.0", "day": 0}), 422, "validation_failed")


@pytest.mark.parametrize("p", GOOD_PKGS)
def test_release_good_package(w, p):
    expect(w.release(p, "1.0.0"), 201)


@pytest.mark.parametrize("d", BAD_DAYS)
def test_release_bad_day(w, d):
    expect(w.feed.post("/releases", {"package": "libz", "version": "1.0.0", "day": d}), 422, "validation_failed")


def test_release_missing_fields_and_extras(w):
    for body in ({}, {"package": "libz"}, {"package": "libz", "version": "1.0.0"},
                 {"version": "1.0.0", "day": 0}, {"package": "libz", "day": 0},
                 {"package": "libz", "version": "1.0.0", "day": 0, "extra": 1}):
        expect(w.feed.post("/releases", body), 422, "validation_failed")


@pytest.mark.parametrize("raw", [b"", b"{", b"null", b"[]", b"1", b'"x"', b"{'a':1}", b'{"package":"libz",}',
                                 b"\xff\xfe"])
def test_malformed_bodies(w, raw):
    for path, c in (("/releases", w.feed), ("/plans", w.ops), ("/advisories", w.feed),
                    ("/deployments/d1/scans", w.scanner), ("/deployments/d1/changes", w.ops),
                    ("/tokens", w.ops)):
        expect(c.req("POST", path, raw=raw), 422, "validation_failed")
    expect(w.feed.req("POST", "/advisories/A1/exploited", raw=raw), 404, "not_found")  # path first


def test_malformed_body_for_known_path_ids(w):
    w.advise("A1")
    expect(w.feed.req("POST", "/advisories/A1/exploited", raw=b"{"), 422, "validation_failed")
    expect(w.feed.req("POST", "/advisories/A1/exploited", raw=b"[]"), 422, "validation_failed")
    expect(w.feed.post("/advisories/A1/exploited", {"day": 0, "x": 1}), 422, "validation_failed")
    expect(w.feed.post("/advisories/A1/exploited", {}), 422, "validation_failed")


def test_whole_number_float_day(w):
    # 3.0 is not an integer type; strict services reject, lenient accept. Report only.
    r = w.feed.post("/releases", {"package": "libz", "version": "1.0.0", "day": 3.0})
    assert r.status_code in (201, 422)


@pytest.mark.parametrize("a", GOOD_IDS)
def test_advisory_good_ids(w, a):
    expect(w.advise(a), 201)


@pytest.mark.parametrize("a", BAD_IDS)
def test_advisory_bad_ids(w, a):
    expect(w.feed.post("/advisories", {"advisory_id": a, "package": "libz",
                                       "ranges": [{"introduced": None, "fixed": None}],
                                       "severity": 1, "likelihood": 1, "day": 0}), 422, "validation_failed")


@pytest.mark.parametrize("sev,lik,ok", [(0, 0, 1), (100, 1000, 1), (-1, 0, 0), (101, 0, 0), (0, -1, 0),
                                        (0, 1001, 0), (1.5, 0, 0), (0, 1.5, 0), ("5", 0, 0), (0, "5", 0),
                                        (True, 0, 0), (0, False, 0), (None, 0, 0), (0, None, 0)])
def test_advisory_severity_likelihood_bounds(w, sev, lik, ok):
    r = w.advise("A1", sev=sev, lik=lik)
    expect(r, 201) if ok else expect(r, 422, "validation_failed")


def test_advisory_ranges_cardinality_and_shape(w):
    one = {"introduced": None, "fixed": None}
    expect(w.advise("A0", ranges=[]), 422, "validation_failed")
    expect(w.advise("A1", ranges=[one] * 10), 201)
    expect(w.advise("A2", ranges=[one] * 11), 422, "validation_failed")
    for bad in ({"introduced": "1.0.0"}, {"fixed": "1.0.0"}, {}, {"introduced": "1.0.0", "fixed": "2.0.0", "x": 1},
                {"introduced": "1.0", "fixed": None}, {"introduced": None, "fixed": "01.0.0"},
                {"introduced": 1, "fixed": None}, {"introduced": "2.0.0", "fixed": "1.0.0"},
                {"introduced": "1.0.0", "fixed": "1.0.0"}, {"introduced": "1.10.0", "fixed": "1.9.0"}):
        expect(w.advise("B", ranges=[bad]), 422, "validation_failed")
    for notlist in ({}, "x", 1, {"introduced": None, "fixed": None}):
        expect(w.advise("B", ranges=notlist), 422, "validation_failed")
    expect(w.feed.post("/advisories", {"advisory_id": "B", "package": "libz", "ranges": None, "severity": 1,
                                       "likelihood": 1, "day": 0}), 422, "validation_failed")
    expect(w.advise("B", ranges=[one, None]), 422, "validation_failed")
    expect(w.advise("B", ranges=["1.0.0"]), 422, "validation_failed")
    # introduced < fixed numerically, not lexically
    expect(w.advise("C", ranges=[{"introduced": "1.9.0", "fixed": "1.10.0"}]), 201)
    # open-ended
    expect(w.advise("D", ranges=[{"introduced": "1.0.0", "fixed": None}]), 201)
    expect(w.advise("E", ranges=[{"introduced": None, "fixed": "1.0.0"}]), 201)
    # invalid second range spoils the whole request
    expect(w.advise("F", ranges=[one, {"introduced": "2", "fixed": None}]), 422, "validation_failed")
    expect(w.ops.get("/advisories/F"), 404, "not_found")


def test_advisory_extras_and_missing(w):
    base = {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}],
            "severity": 1, "likelihood": 1, "day": 0}
    for k in list(base):
        b = dict(base)
        del b[k]
        expect(w.feed.post("/advisories", b), 422, "validation_failed")
    expect(w.feed.post("/advisories", {**base, "published_day": 3}), 422, "validation_failed")
    expect(w.feed.post("/advisories", {**base, "exploited_day": None}), 422, "validation_failed")
    expect(w.feed.post("/advisories", {**base, "package": "BAD"}), 422, "validation_failed")


def test_scan_validation(w):
    w.release("libz", "1.0.0")
    for body in ({}, {"day": 0}, {"packages": []}, {"day": 0, "packages": None}, {"day": 0, "packages": {}},
                 {"day": 0, "packages": "x"}, {"day": 0, "packages": [], "x": 1},
                 {"day": 0, "packages": [{"package": "libz"}]},
                 {"day": 0, "packages": [{"version": "1.0.0"}]},
                 {"day": 0, "packages": [{"package": "libz", "version": "1.0.0", "x": 1}]},
                 {"day": 0, "packages": [{"package": "libz", "version": "1.0"}]},
                 {"day": 0, "packages": [{"package": "LIBZ", "version": "1.0.0"}]},
                 {"day": 0, "packages": ["libz"]}, {"day": 0, "packages": [None]},
                 {"day": -1, "packages": []}, {"day": "0", "packages": []},
                 {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}] * 2}):
        expect(w.scanner.post("/deployments/d1/scans", body), 422, "validation_failed")
    # validation precedes unknown_release
    expect(w.scanner.post("/deployments/d1/scans", {"day": 0, "packages": [{"package": "nope", "version": "1.0"}]}),
           422, "validation_failed")
    # duplicate wins over unknown release
    expect(w.scanner.post("/deployments/d1/scans", {"day": 0, "packages": [{"package": "nope", "version": "1.0.0"}] * 2}),
           422, "validation_failed")
    expect(w.scan("d1", [{"package": "libz", "version": "1.0.0"}]), 200)


def test_changes_validation(w):
    for body in ({"day": 0}, {}, {"criticality": 2}, {"windows": [1]}, {"day": 0, "criticality": 0},
                 {"day": 0, "criticality": 6}, {"day": 0, "criticality": 2.5}, {"day": 0, "criticality": "2"},
                 {"day": 0, "criticality": True}, {"day": 0, "criticality": None},
                 {"day": 0, "windows": []}, {"day": 0, "windows": [7]}, {"day": 0, "windows": [-1]},
                 {"day": 0, "windows": [1, 1]}, {"day": 0, "windows": "1"}, {"day": 0, "windows": [1.5]},
                 {"day": 0, "windows": ["1"]}, {"day": 0, "windows": None}, {"day": 0, "windows": [True]},
                 {"day": 0, "criticality": 2, "extra": 1}, {"day": 0, "criticality": 2, "team_id": "t2"},
                 {"day": 0, "criticality": 2, "windows": [8]}, {"day": 0, "criticality": 9, "windows": [1]}):
        expect(w.ops.post("/deployments/d1/changes", body), 422, "validation_failed")
    r = expect(w.change("d1", criticality=5), 200).json()["deployment"]
    assert r["criticality"] == 5 and sorted(r["windows"]) == [0, 3]
    r = expect(w.change("d1", windows=[6, 2, 0]), 200).json()["deployment"]
    assert r["criticality"] == 5 and sorted(r["windows"]) == [0, 2, 6]
    r = expect(w.change("d1", criticality=1, windows=[0, 1, 2, 3, 4, 5, 6]), 200).json()["deployment"]
    assert r["criticality"] == 1 and sorted(r["windows"]) == list(range(7))


def test_plan_validation(w):
    for body in ({}, {"day": 0}, {"slots": 1}, {"day": 0, "slots": -1}, {"day": 0, "slots": 1001},
                 {"day": 0, "slots": 1.5}, {"day": 0, "slots": "1"}, {"day": 0, "slots": None},
                 {"day": 0, "slots": True}, {"day": -1, "slots": 1}, {"day": 0, "slots": 1, "x": 1}):
        expect(w.ops.post("/plans", body), 422, "validation_failed")
    expect(w.plan(day=0, slots=0), 201)
    expect(w.plan(day=1, slots=1000), 201)


def test_idempotency_key_header_validation(w):
    ok = {"package": "libz", "version": "1.0.0", "day": 0}
    expect(w.feed.req("POST", "/releases", ok, k=None), 422, "validation_failed")
    expect(w.feed.req("POST", "/releases", ok, k=""), 422, "validation_failed")
    expect(w.feed.req("POST", "/releases", ok, k="k" * 201), 422, "validation_failed")
    expect(w.feed.req("POST", "/releases", {**ok, "version": "1.0.1"}, k="k" * 200), 201)
    expect(w.feed.req("POST", "/releases", {**ok, "version": "1.0.2"}, k="k"), 201)
    expect(w.feed.req("POST", "/releases", {**ok, "version": "1.0.3"}, k="a b:c/d"), 201)
    for path, c, body in (("/advisories", w.feed, {"advisory_id": "A", "package": "libz",
                                                   "ranges": [{"introduced": None, "fixed": None}],
                                                   "severity": 1, "likelihood": 1, "day": 0}),
                          ("/plans", w.ops, {"day": 0, "slots": 1}),
                          ("/deployments/d1/scans", w.scanner, {"day": 0, "packages": []}),
                          ("/deployments/d1/changes", w.ops, {"day": 0, "criticality": 2}),
                          ("/tokens", w.ops, {"team_id": "t1", "token": "zz-1", "day": 0})):
        expect(c.req("POST", path, body, k=None), 422, "validation_failed")
        expect(c.req("POST", path, body, k="k" * 201), 422, "validation_failed")
    w.advise("A1")
    expect(w.feed.req("POST", "/advisories/A1/exploited", {"day": 0}, k=None), 422, "validation_failed")
    expect(w.feed.req("POST", "/advisories/A1/exploited", {"day": 0}, k="k" * 201), 422, "validation_failed")


def test_invalid_request_does_not_raise_day(w):
    expect(w.feed.post("/releases", {"package": "libz", "version": "bad", "day": 50}), 422)
    assert w.summary()["day"] == 0
    expect(w.release("libz", "1.0.0", day=3), 201)


def test_reset_validation_leaves_state(w):
    w.release("libz", "1.0.0", day=5)
    good = w.body
    bads = []
    b = default_reset(); b["teams"].append({"team_id": "t1", "token": "dup-tok"}); bads.append(b)
    b = default_reset(); b["teams"][1]["token"] = b["teams"][0]["token"]; bads.append(b)
    b = default_reset(); b["feed_token"] = b["ops_token"]; bads.append(b)
    b = default_reset(); b["feed_token"] = "tt-t1"; bads.append(b)
    b = default_reset(); b["deployments"][0]["team_id"] = "tx"; bads.append(b)
    b = default_reset(); b["deployments"][1]["deployment_id"] = "d1"; bads.append(b)
    b = default_reset(); b["deployments"][0]["criticality"] = 0; bads.append(b)
    b = default_reset(); b["deployments"][0]["criticality"] = 6; bads.append(b)
    b = default_reset(); b["deployments"][0]["windows"] = []; bads.append(b)
    b = default_reset(); b["deployments"][0]["windows"] = [1, 1]; bads.append(b)
    b = default_reset(); b["deployments"][0]["windows"] = [7]; bads.append(b)
    b = default_reset(); b["deployments"][0]["x"] = 1; bads.append(b)
    b = default_reset(); b["teams"][0]["x"] = 1; bads.append(b)
    b = default_reset(); b["extra"] = 1; bads.append(b)
    b = default_reset(); b["ops_token"] = ""; bads.append(b)
    b = default_reset(); del b["scanner_token"]; bads.append(b)
    b = default_reset(); b["teams"][0]["team_id"] = "bad id"; bads.append(b)
    b = default_reset(); b["deployments"][0]["deployment_id"] = "x" * 65; bads.append(b)
    b = default_reset(); b["teams"] = "x"; bads.append(b)
    for bad in bads:
        r = w.http.post("/_test/reset", json=bad)
        assert r.status_code == 422 and code(r) == "validation_failed", (bad, r.status_code, r.text[:200])
    for raw in (b"", b"{", b"[]", b"null"):
        r = w.http.post("/_test/reset", content=raw, headers={"Content-Type": "application/json"})
        assert r.status_code == 422
    # state unchanged: day 5 and the release are still there
    assert w.summary()["day"] == 5
    expect(w.release("libz", "1.0.0", day=5), 409, "already_released")
    expect(w.ops.get("/deployments/d1"), 200)


def test_reset_good_edge_shapes(w):
    # no teams, no deployments is a valid (empty) fleet
    b = {"teams": [], "deployments": [], "feed_token": "f1", "scanner_token": "s1", "ops_token": "o1"}
    w.reset(b)
    assert Caller("o1", w.http).get("/summary").json() == {"day": 0, "open_exposures": 0, "overdue": 0,
                                                            "exploited_open": 0, "risk": 0}
    w.reset(default_reset())
