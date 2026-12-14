"""R1 — release `requires`: shape, validation (precedence of simultaneous faults), echo, idempotency."""
import pytest

from lib3 import *


def ok(r):
    expect(r, 201)
    return r.json()["release"]


def test_release_always_shows_requires(w):
    r = ok(rel(w, "libz", "1.0.0"))
    assert r == {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0, "requires": []}
    r = ok(rel(w, "libz", "1.1.0", requires=[]))
    assert r["requires"] == []
    r = ok(rel(w, "api", "1.0.0", eco="wren", requires=[rq("libz", "1.0.0", "2.0.0")]))
    assert r == {"ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0,
                 "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}]}


def test_requires_echo_keeps_text_and_null_bounds(w):
    r = ok(rel(w, "api", "1.0.0", eco="crane", requires=[rq("a", None, None), rq("b", "1.0", "01.1~"), rq("c", "1:0.1", None)]))
    got = {x["package"]: x["range"] for x in r["requires"]}
    assert got == {"a": {"introduced": None, "fixed": None}, "b": {"introduced": "1.0", "fixed": "01.1~"},
                   "c": {"introduced": "1:0.1", "fixed": None}}
    assert [x["package"] for x in r["requires"]] == ["a", "b", "c"], "order as given (not mandated; informational)"


def test_ten_allowed_eleven_not(w):
    ten = [rq(f"p{i}") for i in range(10)]
    ok(rel(w, "api", "1.0.0", requires=ten))
    expect(rel(w, "api", "1.1.0", requires=ten + [rq("p10")]), 422, "validation_failed")
    assert w.summary()["day"] == 0
    # the refused version was not released
    expect(w.scan("d1", [{"package": "api", "version": "1.1.0"}]), 409, "unknown_release")


def test_target_package_need_not_exist_and_may_be_released_later(w):
    ok(rel(w, "api", "1.0.0", requires=[rq("ghost", "1.0.0", None)]))
    ok(rel(w, "ghost", "1.0.0"))


@pytest.mark.parametrize("bad", [
    pytest.param([rq("libz"), rq("libz", "1.0.0")], id="dup"),
    pytest.param([rq("libz"), rq("libz")], id="dup-identical"),
    pytest.param([rq("api")], id="self"),
    pytest.param([rq("api", "1.0.0", "2.0.0")], id="self-ranged"),
    pytest.param([rq("libz", "2.0.0", "1.0.0")], id="reversed-range"),
    pytest.param([rq("libz", "1.0.0", "1.0.0")], id="empty-range"),
    pytest.param([rq("libz", "1.2", None)], id="bad-version-intro"),
    pytest.param([rq("libz", None, "01.0.0")], id="bad-version-fixed"),
    pytest.param([rq("libz", None, 3)], id="nonstring-bound"),
    pytest.param([rq("Libz")], id="bad-name-upper"),
    pytest.param([rq("")], id="bad-name-empty"),
    pytest.param([rq("a" * 65)], id="bad-name-long"),
    pytest.param([rq(5)], id="name-nonstring"),
    pytest.param([{"package": "libz"}], id="no-range"),
    pytest.param([{"range": {"introduced": None, "fixed": None}}], id="no-package"),
    pytest.param([{"package": "libz", "range": None}], id="range-null"),
    pytest.param([{"package": "libz", "range": []}], id="range-list"),
    pytest.param([{"package": "libz", "range": {"introduced": None, "fixed": None}, "extra": 1}], id="extra-entry-field"),
    pytest.param([{"package": "libz", "range": {"introduced": None, "fixed": None, "x": 1}}], id="extra-range-field"),
    pytest.param([{"package": "libz", "ecosystem": "plain", "range": {"introduced": None, "fixed": None}}], id="entry-ecosystem"),
    pytest.param(["libz"], id="entry-string"),
    pytest.param([None], id="entry-null"),
    pytest.param([[]], id="entry-list"),
    pytest.param("libz", id="str"),
    pytest.param({}, id="object"),
    pytest.param({"package": "libz"}, id="object-entry"),
    pytest.param(5, id="int"),
    pytest.param(True, id="bool"),
    pytest.param(1.5, id="float"),
])
def test_bad_requires_is_422_and_changes_nothing(w, bad):
    expect(rel(w, "api", "1.0.0", requires=bad), 422, "validation_failed")
    assert w.summary()["day"] == 0
    ok(rel(w, "api", "1.0.0", requires=[]))   # not released by the refused attempt


def test_range_order_is_the_ecosystems(w):
    # heron: 2.0 and 2.0.0 are the same version -> introduced is not older than fixed
    expect(rel(w, "api", "1.0", eco="heron", requires=[rq("libz", "2.0", "2.0.0")]), 422, "validation_failed")
    ok(rel(w, "api", "1.0", eco="heron", requires=[rq("libz", "2.0", "2.0.1")]))
    # crane: 1.0 and 1.0-0 and 0:1.0 are the same version
    expect(rel(w, "api", "1.0", eco="crane", requires=[rq("libz", "1.0", "0:1.0-0")]), 422, "validation_failed")
    expect(rel(w, "api", "1.0", eco="crane", requires=[rq("libz", "1.0", "1.0~rc1")]), 422, "validation_failed")
    ok(rel(w, "api", "1.0", eco="crane", requires=[rq("libz", "1.0~rc1", "1.0")]))
    # wren: pre-release is older than release; build ignored
    expect(rel(w, "api", "1.0.0", eco="wren", requires=[rq("libz", "1.0.0", "1.0.0-rc.1")]), 422, "validation_failed")
    expect(rel(w, "api", "1.0.0", eco="wren", requires=[rq("libz", "1.0.0+a", "1.0.0+b")]), 422, "validation_failed")
    ok(rel(w, "api", "1.0.0", eco="wren", requires=[rq("libz", "1.0.0-rc.1", "1.0.0")]))
    # a plain version text is not a valid heron/crane/wren one where it would be invalid in that ecosystem
    expect(rel(w, "api", "1.0.1", eco="wren", requires=[rq("libz", "1.0", None)]), 422, "validation_failed")
    expect(rel(w, "api", "1.0.1", eco="plain", requires=[rq("libz", "1.0.0-rc1", None)]), 422, "validation_failed")
    expect(rel(w, "api", "1.0.2", eco="heron", requires=[rq("libz", "1.0.0-rc1", None)]), 422, "validation_failed")
    expect(rel(w, "api", "1.0.2", eco="plain", requires=[rq("libz", "x" * 65, None)]), 422, "validation_failed")
    expect(rel(w, "api", "1.0.3", eco="crane", requires=[rq("libz", "1." + "9" * 10, None)]), 422, "validation_failed")


def test_same_package_name_in_other_ecosystem_is_fine(w):
    """the 'self' rule is per package (ecosystem + name): a heron 'api' may require 'api' only in heron -> self."""
    expect(rel(w, "api", "1.0", eco="heron", requires=[rq("api")]), 422, "validation_failed")
    ok(rel(w, "api", "1.0", eco="heron", requires=[rq("libz")]))
    ok(rel(w, "api", "1.0", eco="crane", requires=[rq("libz")]))


def test_fault_precedence(w):
    bad = [rq("api")]
    # auth first, then the body
    expect(w.anon.post("/releases", {"package": "api", "version": "1.0.0", "day": 0, "requires": bad}), 401, "unauthenticated")
    expect(w.ops.post("/releases", {"package": "api", "version": "1.0.0", "day": 0, "requires": bad}), 403, "forbidden")
    # body before stale_time and before already_released
    ok(rel(w, "api", "1.0.0", day=5))
    expect(rel(w, "api", "1.0.0", day=5, requires=bad), 422, "validation_failed")
    expect(rel(w, "api", "1.1.0", day=1, requires=bad), 422, "validation_failed")
    expect(rel(w, "api", "1.1.0", day=1, requires=[]), 409, "stale_time")
    # a valid requires on an already released version stays already_released
    expect(rel(w, "api", "1.0.0", day=5, requires=[rq("libz")]), 409, "already_released")
    # idempotency header problems come with the body check (422 either way)
    expect(rel(w, "api", "1.2.0", day=5, requires=[rq("libz")], k=None), 422, "validation_failed")
    # bad requires + bad version: still 422
    expect(rel(w, "api", "x", day=5, requires=bad), 422, "validation_failed")
    # unknown extra field + valid requires
    expect(w.feed.post("/releases", {"package": "api", "version": "1.3.0", "day": 5, "requirements": []}), 422, "validation_failed")


def test_same_requires_does_not_make_versions_equal(w):
    ok(rel(w, "api", "1.0.0", requires=[rq("libz")]))
    ok(rel(w, "api", "1.0.1", requires=[rq("libz")]))
    expect(rel(w, "api", "1.0.0", requires=[]), 409, "already_released")   # requires don't matter to identity
    ok(rel(w, "api", "1.0.0", eco="heron", requires=[]))


def test_idempotency_with_requires(w):
    k = key()
    body = {"package": "api", "version": "1.0.0", "day": 0, "requires": [rq("libz", "1.0.0", None)]}
    r1 = expect(w.feed.post("/releases", body, k=k), 201)
    r2 = expect(w.feed.post("/releases", body, k=k), 201)
    assert r1.json() == r2.json() and r2.json()["release"]["requires"] == body["requires"]
    expect(w.feed.post("/releases", {**body, "requires": []}, k=k), 409, "idempotency_key_reuse")
    expect(w.feed.post("/releases", {**body, "requires": [rq("libz", "1.0.0", "2.0.0")]}, k=k), 409, "idempotency_key_reuse")
    body.pop("requires")
    expect(w.feed.post("/releases", body, k=k), 409, "idempotency_key_reuse")
    # refusal is replayed too
    k2 = key()
    bad = {"package": "api", "version": "1.1.0", "day": 0, "requires": [rq("api")]}
    a = expect(w.feed.post("/releases", bad, k=k2), 422, "validation_failed")
    b = expect(w.feed.post("/releases", bad, k=k2), 422, "validation_failed")
    assert a.json() == b.json()
    # and a 409 already_released is replayed even after... a new release by other key
    k3 = key()
    expect(w.feed.post("/releases", {"package": "api", "version": "1.0.0", "day": 0}, k=k3), 409, "already_released")
    expect(w.feed.post("/releases", {"package": "api", "version": "1.0.0", "day": 0}, k=k3), 409, "already_released")


def test_requires_list_roles_and_order_independent_of_input_order(w):
    r = ok(rel(w, "api", "1.0.0", requires=[rq("zz"), rq("aa"), rq("mm")]))
    assert sorted(x["package"] for x in r["requires"]) == ["aa", "mm", "zz"]
