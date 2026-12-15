"""E1/E2: ecosystems and per-ecosystem versions, black-box against the stage-2 spec."""
import itertools

import pytest

import vers
from lib import *

BAD_ECO = ["Plain", "PLAIN", "npm", "", " plain", "plain ", "wren\n", 1, 0, True, False, None, ["plain"], {"a": 1}, 1.5]


def all_texts():
    seen = []
    for e in ECOS:
        for t in vers.VALID[e] + vers.INVALID[e]:
            if t not in seen:
                seen.append(t)
    for e in ECOS:
        for ch in vers.CHAINS[e]:
            for t in ch:
                if t not in seen:
                    seen.append(t)
    return seen


# ------------------------------------------------------------------ E1 ecosystem field
@pytest.mark.parametrize("eco", [None, *ECOS])
def test_release_record_has_ecosystem(w, eco):
    r = expect(w.release("libz", "1.0.0", 0, eco=eco), 201)
    assert r.json() == {"release": {"ecosystem": eco or "plain", "package": "libz", "version": "1.0.0", "day": 0, "requires": []}}


@pytest.mark.parametrize("bad", BAD_ECO)
def test_bad_ecosystem_everywhere(w, bad):
    expect(w.release("libz", "1.0.0", 0), 201)
    expect(w.feed.post("/releases", {"package": "libz", "version": "1.0.1", "day": 0, "ecosystem": bad}), 422, "validation_failed")
    expect(w.feed.post("/advisories", {"advisory_id": "A1", "package": "libz", "ecosystem": bad,
                                       "ranges": [{"introduced": None, "fixed": "1.0.1"}], "severity": 5,
                                       "likelihood": 5, "day": 0}), 422, "validation_failed")
    expect(w.scanner.post("/deployments/d1/scans", {"day": 0, "packages": [
        {"package": "libz", "version": "1.0.0", "ecosystem": bad}]}), 422, "validation_failed")
    # nothing was changed by any of them
    assert w.deployment("d1")["packages"] == [] and w.deployment("d1")["last_scan_day"] is None
    expect(w.advise("A1", ranges=[{"introduced": None, "fixed": "1.0.1"}]), 201)   # id still free


@pytest.mark.parametrize("bad", ["npm", "Wren", "", 7])
def test_bad_ecosystem_query(w, bad):
    if bad == "":
        pytest.skip("empty query value is not specified for the API")
    expect(w.exposures(ecosystem=bad), 422, "validation_failed")
    expect(w.teams["t1"].get("/exposures", params={"ecosystem": bad}), 422, "validation_failed")


def test_same_name_two_ecosystems_are_two_packages(w):
    for e in ("wren", "crane", "heron", "plain"):
        expect(w.release("libz", "1.0.0", 0, eco=e) if e != "crane" else w.release("libz", "1.0", 0, eco=e), 201)
    expect(w.release("libz", "1.0.0", 0, eco="wren"), 409, "already_released")
    expect(w.release("libz", "1.0.0", 0), 409, "already_released")        # plain
    expect(w.release("libz", "1.0.0", 0, eco="plain"), 409, "already_released")
    expect(w.release("libz", "1.0", 0, eco="crane"), 409, "already_released")


def test_same_name_two_ecosystems_scan_unknown(w):
    expect(w.release("libz", "1.0.0", 0, eco="wren"), 201)
    expect(w.release("libz", "1.0.0", 0, eco="crane"), 201)
    expect(w.scan("d1", {("wren", "libz"): "1.0.0", ("crane", "libz"): "1.0.0"}), 200)
    expect(w.scan("d1", {("heron", "libz"): "1.0.0"}), 409, "unknown_release")
    expect(w.scan("d1", {"libz": "1.0.0"}), 409, "unknown_release")           # plain libz not released
    expect(w.scan("d1", {("wren", "libz"): "1.0.1"}), 409, "unknown_release")
    # both may be run, listed in order of ecosystem then package
    d = w.deployment("d1")
    assert [(p["ecosystem"], p["package"]) for p in d["packages"]] == [("crane", "libz"), ("wren", "libz")]


def test_scan_duplicate_is_per_ecosystem_package(w):
    for e in ("wren", "crane"):
        expect(w.release("libz", "1.0.0", 0, eco=e), 201)
    expect(w.release("libz", "1.0.0", 0), 201)
    ok = [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
          {"ecosystem": "crane", "package": "libz", "version": "1.0.0"},
          {"package": "libz", "version": "1.0.0"}]
    expect(w.scan("d1", ok), 200)
    for dup in ([ok[0], ok[0]], [ok[2], {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}], [ok[1], ok[1]]):
        expect(w.scan("d1", dup), 422, "validation_failed")
    assert len(w.deployment("d1")["packages"]) == 3


def test_deployment_package_order(w):
    names = [("wren", "zz"), ("wren", "aa"), ("heron", "mm"), ("plain", "b"), ("crane", "zz"), ("crane", "a-b"),
             ("crane", "a0"), ("plain", "a"), ("heron", "libz"), ("wren", "libz")]
    for e, n in names:
        expect(w.release(n, "1.0.0" if e in ("plain", "wren") else "1.0", 0, eco=e), 201)
    pk = {(e, n): ("1.0.0" if e in ("plain", "wren") else "1.0") for e, n in names}
    expect(w.scan("d1", pk), 200)
    got = [(p["ecosystem"], p["package"]) for p in w.deployment("d1")["packages"]]
    assert got == sorted(pk), got
    r = w.teams["t1"].get("/deployments/d1")
    assert [(p["ecosystem"], p["package"]) for p in r.json()["deployment"]["packages"]] == sorted(pk)
    # record shape of a package entry
    assert set(w.deployment("d1")["packages"][0]) == {"ecosystem", "package", "version"}


def test_extra_and_wrong_type_fields_in_nested_bodies(w):
    expect(w.release("libz", "1.0.0", 0), 201)
    expect(w.scan("d1", [{"package": "libz", "version": "1.0.0", "extra": 1}]), 422, "validation_failed")
    expect(w.scan("d1", [{"package": "libz", "version": "1.0.0", "ecosystem": "plain", "extra": 1}]), 422, "validation_failed")
    expect(w.scan("d1", [{"package": "libz", "version": 1}]), 422, "validation_failed")
    expect(w.scan("d1", [{"package": "libz"}]), 422, "validation_failed")
    expect(w.feed.post("/releases", {"package": "libz", "version": "1.0.1", "day": 0, "x": 1}), 422, "validation_failed")
    expect(w.advise("A1", ranges=[{"introduced": None, "fixed": "1.0.1", "ecosystem": "plain"}]), 422, "validation_failed")


# ------------------------------------------------------------------ E2 versions
@pytest.mark.parametrize("eco", ECOS)
def test_release_version_validity_all_texts(w, eco):
    """Every text of every ecosystem's corpus: accepted iff it is a version of THIS ecosystem."""
    for i, t in enumerate(all_texts()):
        r = w.release(f"p{i}", t, 0, eco=eco)
        if vers.valid(eco, t):
            expect(r, 201)
            assert r.json()["release"] == {"ecosystem": eco, "package": f"p{i}", "version": t, "day": 0, "requires": []}, t
        else:
            assert r.status_code == 422 and code(r) == "validation_failed", (eco, t, r.status_code, r.text[:120])


@pytest.mark.parametrize("eco", ECOS)
def test_version_length_limit(w, eco):
    fill = {"plain": None, "wren": "1.0.0-" + "a" * 58, "heron": None, "crane": "1" + "a" * 63}[eco]
    if fill is None:
        pytest.skip("no 64-char text in this ecosystem")
    assert len(fill) == 64
    expect(w.release("p1", fill, 0, eco=eco), 201)
    expect(w.release("p2", fill + "a", 0, eco=eco), 422, "validation_failed")


def test_version_length_limit_with_numeric_padding(w):
    # 65+ characters of otherwise valid text is 422 (crane allows many runs; leading zeros allowed in digit runs)
    t64 = "1." + "0" * 8 + (".0" * 27)[:54]
    t64 = t64[:64]
    assert vers.valid("crane", t64) and len(t64) == 64
    expect(w.release("p1", t64, 0, eco="crane"), 201)
    expect(w.release("p2", t64 + "0", 0, eco="crane"), 422, "validation_failed")
    t = "1+" + "0" * 70
    expect(w.release("p3", t, 0, eco="crane"), 422, "validation_failed")


@pytest.mark.parametrize("eco", ECOS)
def test_same_version_uniqueness_by_order(w, eco):
    for gi, g in enumerate(vers.SAME[eco] or [["1.0.0"]]):
        pkg = f"p{gi}"
        expect(w.release(pkg, g[0], 0, eco=eco), 201)
        for t in g:
            r = w.release(pkg, t, 0, eco=eco)
            expect(r, 409, "already_released")
    # records echo the text as originally given: a scan with an equal text is accepted, deployment echoes the scan's text
    for gi, g in enumerate(vers.SAME[eco]):
        pkg = f"p{gi}"
        for t in g:
            expect(w.scan("d1", {(eco, pkg): t}), 200)
            assert w.deployment("d1")["packages"] == [{"ecosystem": eco, "package": pkg, "version": t}]


@pytest.mark.parametrize("eco", ECOS)
def test_distinct_versions_are_not_same(w, eco):
    for ci, ch in enumerate(vers.CHAINS[eco]):
        pkg = f"c{ci}"
        for t in ch:
            expect(w.release(pkg, t, 0, eco=eco), 201)      # all strictly ordered => all distinct


def test_wren_build_metadata_ignored_but_prerelease_not(w):
    expect(w.release("p", "1.0.0-rc.1+a", 0, eco="wren"), 201)
    expect(w.release("p", "1.0.0-rc.1+b", 0, eco="wren"), 409, "already_released")
    expect(w.release("p", "1.0.0-rc.2", 0, eco="wren"), 201)
    expect(w.release("p", "1.0.0", 0, eco="wren"), 201)
    expect(w.release("p", "1.0.0+z", 0, eco="wren"), 409, "already_released")


def test_scan_unknown_release_uses_order_not_text(w):
    expect(w.release("p", "2.0", 0, eco="heron"), 201)
    r = expect(w.scan("d1", {("heron", "p"): "2.0.0.0"}), 200)
    assert r.json()["deployment"]["packages"] == [{"ecosystem": "heron", "package": "p", "version": "2.0.0.0"}]
    expect(w.scan("d1", {("heron", "p"): "2.0.0.1"}), 409, "unknown_release")
    expect(w.scan("d1", {("heron", "p"): "2.0.post0"}), 409, "unknown_release")
    # a later scan rewrites the text again
    expect(w.scan("d1", {("heron", "p"): "0!2"}), 200)
    assert w.deployment("d1")["packages"][0]["version"] == "0!2"


def test_scan_wrong_ecosystem_text_is_422_before_unknown_release(w):
    expect(w.release("p", "1.0.0", 0, eco="wren"), 201)
    # "1.0rc1" is heron text: in wren it is not a version => 422 (not 409 unknown_release)
    expect(w.scan("d1", {("wren", "p"): "1.0rc1"}), 422, "validation_failed")
    # both faults at once: invalid text AND an unreleased-but-valid entry -> 422
    expect(w.scan("d1", [{"ecosystem": "wren", "package": "p", "version": "1.0.0"},
                         {"ecosystem": "wren", "package": "q", "version": "9.9.9"},
                         {"ecosystem": "wren", "package": "r", "version": "1.0"}]), 422, "validation_failed")
    # invalid beats stale_time
    expect(w.scan("d1", {("wren", "p"): "1.0.0"}, day=20), 200)
    expect(w.scan("d1", {("wren", "p"): "bogus"}, day=1), 422, "validation_failed")
    expect(w.scan("d1", {("wren", "p"): "1.0.0"}, day=1), 409, "stale_time")      # stage 4: more than 14 below


# ------------------------------------------------------------------ advisories
def test_advisory_record_and_get(w):
    for eco in (None, *ECOS):
        aid = f"A-{eco}"
        ver = {None: "1.0.0", "plain": "1.0.0", "wren": "1.0.0-rc.1", "heron": "1.0rc1", "crane": "1.0~rc1-1"}[eco]
        rg = [{"introduced": None, "fixed": ver}]
        r = expect(w.advise(aid, ranges=rg, eco=eco, day=0), 201)
        adv = r.json()["advisory"]
        assert adv["ecosystem"] == (eco or "plain") and adv["ranges"] == rg and adv["package"] == "libz"
        assert set(adv) == {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood",
                            "published_day", "exploited_day", "amended_day", "withdrawn_day"}
        g = expect(w.ops.get(f"/advisories/{aid}"), 200).json()["advisory"]
        assert g == adv


@pytest.mark.parametrize("eco", ECOS)
def test_range_bounds_validated_in_advisory_ecosystem(w, eco):
    for i, t in enumerate(all_texts()):
        for slot in ("introduced", "fixed"):
            rg = [{"introduced": None, "fixed": None}]
            rg[0][slot] = t
            r = w.advise(f"{slot}{i}", ranges=rg, eco=eco)
            if vers.valid(eco, t):
                expect(r, 201)
                assert r.json()["advisory"]["ranges"] == rg
            else:
                assert r.status_code == 422, (eco, slot, t, r.status_code)


@pytest.mark.parametrize("eco", ECOS)
def test_range_introduced_must_be_older_than_fixed(w, eco):
    n = 0
    for ch in vers.CHAINS[eco]:
        for a, b in itertools.combinations(ch, 2):
            n += 1
            expect(w.advise(f"ok{n}", ranges=[{"introduced": a, "fixed": b}], eco=eco), 201)
            n += 1
            r = w.advise(f"rev{n}", ranges=[{"introduced": b, "fixed": a}], eco=eco)
            assert r.status_code == 422, (eco, b, a)
            n += 1
            r = w.advise(f"eq{n}", ranges=[{"introduced": a, "fixed": a}], eco=eco)
            assert r.status_code == 422, (eco, a, a)
    for g in vers.SAME[eco]:
        for a, b in itertools.permutations(g, 2):
            n += 1
            r = w.advise(f"same{n}", ranges=[{"introduced": a, "fixed": b}], eco=eco)
            assert r.status_code == 422, ("same version bounds", eco, a, b)


def test_range_count_and_shapes_still_apply(w):
    expect(w.advise("A1", ranges=[], eco="wren"), 422, "validation_failed")
    expect(w.advise("A2", ranges=[{"introduced": None, "fixed": None}] * 11, eco="wren"), 422, "validation_failed")
    expect(w.advise("A3", ranges=[{"introduced": None, "fixed": None}] * 10, eco="wren"), 201)
    expect(w.advise("A4", ranges=[{"introduced": "1.0.0"}], eco="wren"), 422, "validation_failed")


def test_advisory_validation_precedes_already_exists(w):
    expect(w.advise("A1", ranges=[{"introduced": None, "fixed": "1.0.0"}], eco="wren"), 201)
    expect(w.advise("A1", ranges=[{"introduced": "1.0rc1", "fixed": None}], eco="wren"), 422, "validation_failed")
    expect(w.advise("A1", ranges=[{"introduced": None, "fixed": "1.0.0"}], eco="wren"), 409, "already_exists")
    # an advisory is not tied to the ecosystem of an earlier one with the same id, id stays unique
    expect(w.advise("A1", ranges=[{"introduced": None, "fixed": "1.0"}], eco="heron"), 409, "already_exists")


# ------------------------------------------------------------------ range semantics through exposures
@pytest.mark.parametrize("eco", ECOS)
def test_exposure_membership_follows_the_order(w, eco):
    """for every chain: advisory (i, j) exposes exactly the versions at positions i <= k < j."""
    for ci, ch in enumerate(vers.CHAINS[eco]):
        pkg = f"c{ci}"
        for t in ch:
            expect(w.release(pkg, t, 0, eco=eco), 201)
        advs = {}
        n = len(ch)
        pairs = [(None, j) for j in range(1, n)] + [(i, None) for i in range(n - 1)]
        pairs += [(i, j) for i in range(n) for j in range(i + 1, n)][:30]
        for i, j in pairs:
            aid = f"A{ci}-{i}-{j}"
            rg = [{"introduced": None if i is None else ch[i], "fixed": None if j is None else ch[j]}]
            expect(w.advise(aid, pkg=pkg, ranges=rg, eco=eco, sev=10), 201)
            advs[aid] = (-1 if i is None else i, n + 1 if j is None else j)
        for k, t in enumerate(ch):
            expect(w.scan("d3", {(eco, pkg): t}), 200)
            got = {e["advisory_id"] for e in w.all_exposures(deployment_id="d3", page=500)}
            want = {a for a, (i, j) in advs.items() if i <= k < j}
            assert got == want, (eco, ch, t, got ^ want)
        expect(w.scan("d3", []), 200)


@pytest.mark.parametrize("eco", ["heron", "crane", "wren"])
def test_equal_text_variants_in_ranges_and_scans(w, eco):
    """a deployment at a version written differently from the bound is on the bound's side of it."""
    for g in vers.SAME[eco]:
        if len(g) < 2:
            continue
        pkg = "p" + str(abs(hash(g[0])) % 1000)
        for t in g:
            pass
        expect(w.release(pkg, g[0], 0, eco=eco), 201)
        a, b = g[0], g[1]
        expect(w.advise(f"I{pkg}", pkg=pkg, ranges=[{"introduced": a, "fixed": None}], eco=eco), 201)
        expect(w.advise(f"F{pkg}", pkg=pkg, ranges=[{"introduced": None, "fixed": a}], eco=eco), 201)
        expect(w.scan("d3", {(eco, pkg): b}), 200)
        ids = {e["advisory_id"] for e in w.exposures(deployment_id="d3").json()["exposures"]}
        assert ids == {f"I{pkg}"}, (eco, g, ids)      # at least introduced, not older than fixed
        expect(w.scan("d3", []), 200)


# ------------------------------------------------------------------ exposure listing
EXPO_KEYS = {"deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day", "fix_by",
             "exploited", "overdue", "via", "accepted_until"}


def _two_ecosystem_world():
    w = World()
    expect(w.release("libz", "1.0.0", 0, eco="wren"), 201)
    expect(w.release("libz", "1.0", 0, eco="crane"), 201)
    expect(w.release("libz", "1.0.0", 0), 201)
    expect(w.release("quux", "1.0", 0, eco="heron"), 201)
    for dep in ("d1", "d2", "d3"):
        expect(w.scan(dep, {("wren", "libz"): "1.0.0", ("crane", "libz"): "1.0-0", "libz": "1.0.0",
                            ("heron", "quux"): "1.0.0"}), 200)
    for aid, eco, pkg in (("A1", "wren", "libz"), ("A2", "crane", "libz"), ("A3", None, "libz"), ("A4", "heron", "quux"),
                          ("A5", "wren", "libz")):
        rg = [{"introduced": None, "fixed": None}]
        expect(w.advise(aid, pkg=pkg, ranges=rg, eco=eco, sev=95), 201)
    return w


def test_exposure_records_and_filter():
    w = _two_ecosystem_world()
    allx = w.all_exposures(page=500)
    assert len(allx) == 15 and all(set(e) == EXPO_KEYS - {"accepted_until"} for e in allx)   # all_exposures drops null accepted_until
    ids = [(e["deployment_id"], e["advisory_id"]) for e in allx]
    assert ids == sorted(ids)
    want_eco = {"A1": "wren", "A2": "crane", "A3": "plain", "A4": "heron", "A5": "wren"}
    for e in allx:
        assert e["ecosystem"] == want_eco[e["advisory_id"]]
    # version as the latest scan wrote it
    for e in allx:
        want = {"A1": "1.0.0", "A2": "1.0-0", "A3": "1.0.0", "A4": "1.0.0", "A5": "1.0.0"}[e["advisory_id"]]
        assert e["version"] == want
    for eco in ECOS:
        sel = [e for e in allx if e["ecosystem"] == eco]
        r = expect(w.exposures(ecosystem=eco, limit=500), 200).json()
        assert [{k: v for k, v in e.items() if k != "accepted_until"} for e in r["exposures"]] == sel and r["has_more"] is False, eco
        # paged, with the filter
        assert w.all_exposures(page=2, ecosystem=eco) == sel
        assert w.all_exposures(w.teams["t1"], page=1, ecosystem=eco) == [e for e in sel if e["deployment_id"] in ("d1", "d3")]
    r = w.exposures(ecosystem="wren", limit=3).json()
    assert len(r["exposures"]) == 3 and r["has_more"] is True
    # the filter composes with deployment_id and `after`
    r = w.exposures(ecosystem="wren", deployment_id="d2").json()
    assert [e["advisory_id"] for e in r["exposures"]] == ["A1", "A5"]
    r = w.exposures(ecosystem="heron", after="d1/A4").json()
    assert [(e["deployment_id"], e["advisory_id"]) for e in r["exposures"]] == [("d2", "A4"), ("d3", "A4")]
    # a filter that matches nothing
    w2 = World()
    assert w2.exposures(ecosystem="crane").json() == {"exposures": [], "has_more": False}
    # validation of the new parameter beats a missing deployment? both invalid -> 404 or 422; just require an error
    r = w.exposures(ecosystem="nope", deployment_id="zzz")
    assert r.status_code in (404, 422)


def test_exposure_summary_unchanged_by_ecosystems():
    w = _two_ecosystem_world()
    s = w.summary()
    assert s["open_exposures"] == 15 and s["day"] == 0
    # weight = criticality(3+5+1) x 95 x 5 advisories
    assert s["risk"] == 9 * 95 * 5
