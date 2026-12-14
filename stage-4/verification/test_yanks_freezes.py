"""E4 yanks and E5 freezes (+ their effect on plans), black-box against the stage-2 spec."""
import pytest

import vers
from lib import *

VER = {"plain": ("1.0.0", "1.1.0", "1.2.0", "1.3.0"), "wren": ("1.0.0", "1.1.0-rc.1", "1.1.0", "1.2.0+b"),
       "heron": ("1.0", "1.1rc1", "1.1", "1.2.post1"), "crane": ("1.0-1", "1.1~rc1", "1.1", "1.2-3")}


def yank_ok(w, pkg, ver, day=0, eco=None):
    r = expect(w.yank(pkg, ver, day, eco=eco), 200)
    return r.json()


def plan_ups(w, day, slots):
    r = expect(w.plan(day, slots), 201)
    return r.json()["plan"]["upgrades"]


# ------------------------------------------------------------------------------------------ yanks
@pytest.mark.parametrize("eco", [None, *ECOS])
def test_yank_response_shape_and_released_text(w, eco):
    e = eco or "plain"
    v = VER[e][2]
    expect(w.release("libz", v, 0, eco=eco), 201)
    r = yank_ok(w, "libz", v, 9, eco=eco)
    assert r == {"yank": {"ecosystem": e, "package": "libz", "version": v, "day": 9}}   # day of the yank (ruling)
    assert w.summary()["day"] == 9                       # a 200 raises the highest day


@pytest.mark.parametrize("eco,released,named", [("heron", "2.0", "2.0.0"), ("heron", "2.0", "0!2.0.0.0"),
                                                ("wren", "1.0.0+a", "1.0.0+b"), ("crane", "1.2", "1.2-00"),
                                                ("crane", "1.002", "1.2"), ("heron", "1.0rc1", "1.0.0rc1")])
def test_yank_by_equivalent_text_names_release_as_released(w, eco, released, named):
    expect(w.release("libz", released, 0, eco=eco), 201)
    r = yank_ok(w, "libz", named, 3, eco=eco)
    assert r["yank"]["version"] == released and r["yank"]["day"] == 3
    expect(w.yank("libz", released, 3, eco=eco), 409, "already_yanked")
    expect(w.yank("libz", named, 3, eco=eco), 409, "already_yanked")


def test_yank_record_day(w):
    """coordinator ruling: the answer is the release as released (text) with `day` = the yank request's day.
    Release on day 0, yank on day 9; a replay of the key returns the same body."""
    expect(w.release("libz", "1.0.0", 0), 201)
    b = {"package": "libz", "version": "1.0.0", "day": 9}
    r = expect(w.feed.post("/yanks", b, k="ydk"), 200)
    assert r.json()["yank"]["day"] == 9
    again = w.feed.post("/yanks", b, k="ydk")
    assert (again.status_code, again.json()) == (200, r.json())


def test_yank_errors_and_precedence(w):
    expect(w.release("libz", "1.0.0", 0), 201)
    expect(w.release("libz", "1.0", 0, eco="crane"), 201)
    # unknown release: never released / other ecosystem / other package / other version
    expect(w.yank("libz", "1.1.0", 0), 409, "unknown_release")
    expect(w.yank("nope", "1.0.0", 0), 409, "unknown_release")
    expect(w.yank("libz", "1.0.0", 0, eco="wren"), 409, "unknown_release")
    expect(w.yank("libz", "1.0.1", 0, eco="crane"), 409, "unknown_release")
    yank_ok(w, "libz", "1.0.0", 1)
    expect(w.yank("libz", "1.0.0", 1), 409, "already_yanked")
    # yanking in one ecosystem leaves the same name elsewhere alone
    yank_ok(w, "libz", "1.0", 1, eco="crane")
    expect(w.yank("libz", "1.0", 1, eco="crane"), 409, "already_yanked")
    # a refusal changes nothing: later days are still accepted, the day did not rise
    assert w.summary()["day"] == 1


def test_yank_unknown_release_beats_already_yanked_rule_and_stale(w):
    expect(w.release("libz", "1.0.0", 5), 201)
    # unknown + stale together: stale_time comes first (§4: stale before state)
    expect(w.yank("libz", "9.9.9", 2), 409, "stale_time")
    expect(w.yank("libz", "9.9.9", 5), 409, "unknown_release")
    yank_ok(w, "libz", "1.0.0", 6)
    # already_yanked + stale -> stale_time
    expect(w.yank("libz", "1.0.0", 5), 409, "stale_time")


def test_yank_validation(w):
    expect(w.release("libz", "1.0.0", 0), 201)
    bad = [{}, {"package": "libz", "version": "1.0.0"}, {"package": "libz", "day": 0}, {"version": "1.0.0", "day": 0},
           {"package": "libz", "version": "1.0.0", "day": -1}, {"package": "libz", "version": "1.0.0", "day": "0"},
           {"package": "libz", "version": "1.0.0", "day": 0.5}, {"package": "libz", "version": "1.0.0", "day": True},
           {"package": "libz", "version": "1.0.0", "day": None}, {"package": 1, "version": "1.0.0", "day": 0},
           {"package": "libz", "version": 1, "day": 0}, {"package": "libz", "version": "1.0", "day": 0},
           {"package": "libz", "version": "01.0.0", "day": 0}, {"package": "Libz", "version": "1.0.0", "day": 0},
           {"package": "libz", "version": "1.0.0", "day": 0, "extra": 1}, {"package": "libz", "version": "1.0.0", "day": 0, "ecosystem": "npm"},
           {"package": "libz", "version": "1.0.0", "day": 0, "ecosystem": None},
           {"package": "libz", "version": "1.0.0", "day": 0, "ecosystem": 3},
           {"package": "libz", "version": "1.0rc1", "day": 0},          # heron text in plain
           {"package": "libz", "version": "1.0.0", "day": 0, "ecosystem": "heron", "x": 1},
           {"package": "libz", "version": "1.0.0" + "0" * 70, "day": 0},
           {"package": "", "version": "1.0.0", "day": 0}]
    for b in bad:
        r = w.feed.post("/yanks", b)
        assert r.status_code == 422 and code(r) == "validation_failed", (b, r.status_code, r.text[:120])
    for raw in (b"[]", b"null", b"{", b'"x"', b"1"):
        r = w.feed.post("/yanks", raw=raw)
        assert r.status_code == 422, raw
    # after all of those, nothing is yanked
    yank_ok(w, "libz", "1.0.0", 0)


@pytest.mark.parametrize("eco", ["wren", "heron", "crane"])
def test_yank_wrong_ecosystem_text_is_422_not_409(w, eco):
    expect(w.release("libz", VER[eco][0], 0, eco=eco), 201)
    foreign = {"wren": "1.0rc1", "heron": "1.0.0-rc.1", "crane": "1.0.0-1-2"}[eco]
    assert not vers.valid(eco, foreign)
    expect(w.yank("libz", foreign, 0, eco=eco), 422, "validation_failed")


def test_yank_callers_and_auth(w):
    expect(w.release("libz", "1.0.0", 0), 201)
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    expect(w.anon.post("/yanks", body), 401, "unauthenticated")
    expect(Caller("bogus", w.http).post("/yanks", body), 401, "unauthenticated")
    for who in (w.ops, w.scanner, w.teams["t1"]):
        expect(who.post("/yanks", body), 403, "forbidden")
    # role is checked before the body
    expect(w.ops.post("/yanks", {"junk": 1}), 403, "forbidden")
    expect(w.anon.post("/yanks", {"junk": 1}), 401, "unauthenticated")
    expect(w.ops.get("/yanks"), 404)  if False else None
    expect(w.feed.post("/yanks", body), 200)


def test_yank_idempotency(w):
    expect(w.release("libz", "1.0.0", 0), 201)
    b = {"package": "libz", "version": "1.0.0", "day": 4}
    r1 = expect(w.feed.post("/yanks", b, k="yk1"), 200)
    r2 = w.feed.post("/yanks", b, k="yk1")
    assert (r2.status_code, r2.json()) == (200, r1.json())
    # a retry of the refused second yank returns the refusal again, and stays a refusal
    a = w.feed.post("/yanks", b, k="yk2")
    assert a.status_code == 409 and code(a) == "already_yanked"
    a2 = w.feed.post("/yanks", b, k="yk2")
    assert a2.status_code == 409 and a2.json() == a.json()
    # reuse with a different body / path
    expect(w.feed.post("/yanks", {**b, "day": 5}, k="yk1"), 409, "idempotency_key_reuse")
    expect(w.feed.post("/releases", {"package": "libz", "version": "1.0.1", "day": 5}, k="yk1"), 409, "idempotency_key_reuse")
    # missing / invalid keys
    expect(w.feed.post("/yanks", b, k=None), 422, "validation_failed")
    expect(w.feed.post("/yanks", b, k=""), 422, "validation_failed")
    expect(w.feed.post("/yanks", b, k="x" * 201), 422, "validation_failed")
    # replay recognised although the day is now stale
    expect(w.release("libz", "1.0.1", 20), 201)
    r3 = w.feed.post("/yanks", b, k="yk1")
    assert (r3.status_code, r3.json()) == (200, r1.json())
    # validation precedes the key check: invalid body with a reused key is 422
    expect(w.feed.post("/yanks", {"package": "libz"}, k="yk1"), 422, "validation_failed")
    # a different yank with a new key at a stale day is refused
    expect(w.release("libz", "1.0.2", 20), 201)
    expect(w.feed.post("/yanks", {"package": "libz", "version": "1.0.2", "day": 10}), 409, "stale_time")


def test_yank_does_not_change_what_runs_or_exposures(w):
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        expect(w.release("libz", v, 0), 201)
    expect(w.advise("A1", ranges=[{"introduced": None, "fixed": "1.2.0"}], sev=95), 201)
    expect(w.scan("d3", {"libz": "1.0.0"}), 200)
    before = (w.summary(), w.all_exposures(), w.deployment("d3"))
    yank_ok(w, "libz", "1.0.0", 0)                   # yank what is running
    assert (w.summary(), w.all_exposures(), w.deployment("d3")) == before
    # a scan may still report a yanked release
    r = expect(w.scan("d3", {"libz": "1.0.0"}, day=1), 200)
    assert r.json()["deployment"]["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    # releasing the yanked version again is a duplicate
    expect(w.release("libz", "1.0.0", 2), 409, "already_released")


def test_yanked_release_is_never_a_plan_target(w):
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        expect(w.release("libz", v, 0), 201)
    expect(w.advise("A1", ranges=[{"introduced": None, "fixed": "1.2.0"}], sev=95), 201)
    expect(w.scan("d3", {"libz": "1.0.0"}), 200)
    yank_ok(w, "libz", "1.2.0", 1)
    ups = plan_ups(w, 1, 5)                          # rule 4: an upgrade that closes exists (1.3.0), so it must be made
    assert len(ups) == 1 and ups[0]["deployment_id"] == "d3" and ups[0]["package"] == "libz"
    assert ups[0]["version"] == "1.3.0" and ups[0]["ecosystem"] == "plain"
    yank_ok(w, "libz", "1.3.0", 2)
    assert plan_ups(w, 2, 5) == []                   # nothing closable is left installable
    expect(w.release("libz", "1.4.0", 3), 201)
    ups = plan_ups(w, 3, 1)
    assert [(u["deployment_id"], u["version"]) for u in ups] == [("d3", "1.4.0")]


@pytest.mark.parametrize("eco", ["wren", "heron", "crane"])
def test_yanked_equivalent_text_blocks_target_in_other_ecosystems(w, eco):
    v = VER[eco]
    for x in v:
        expect(w.release("libz", x, 0, eco=eco), 201)
    top = v[3]
    expect(w.advise("A1", pkg="libz", eco=eco, ranges=[{"introduced": None, "fixed": v[3]}], sev=95), 201)
    expect(w.scan("d3", {(eco, "libz"): v[0]}), 200)
    yank_ok(w, "libz", v[3], 1, eco=eco)
    # the only version outside the range is the yanked one: no legal upgrade closes the exposure
    assert plan_ups(w, 1, 3) == []


def test_yank_after_plan_does_not_alter_the_plan_replay(w):
    for v in ("1.0.0", "1.2.0"):
        expect(w.release("libz", v, 0), 201)
    expect(w.advise("A1", ranges=[{"introduced": None, "fixed": "1.2.0"}], sev=95), 201)
    expect(w.scan("d3", {"libz": "1.0.0"}), 200)
    first = w.plan(1, 3, k="pk1")
    assert first.status_code == 201 and len(first.json()["plan"]["upgrades"]) == 1
    yank_ok(w, "libz", "1.2.0", 2)
    again = w.plan(1, 3, k="pk1")
    assert (again.status_code, again.json()) == (201, first.json())


# ----------------------------------------------------------------------------------------- freezes
def test_freeze_shape_and_day_rules(w):
    r = expect(w.freeze("d1", 12, 15, day=10), 201)
    assert r.json() == {"freeze": {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}}
    assert w.summary()["day"] == 10
    expect(w.freeze("d1", 10, 10, day=10), 201)               # from == day and until == from are allowed
    expect(w.freeze("d1", 9, 12, day=10), 422, "validation_failed")      # from < day
    expect(w.freeze("d1", 12, 11, day=10), 422, "validation_failed")     # until < from
    expect(w.freeze("d1", 20, 25, day=3), 409, "stale_time")
    assert w.summary()["day"] == 10                           # refusals changed nothing


def test_freeze_validation(w):
    good = {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}
    bad = []
    for k in good:
        bad.append({x: v for x, v in good.items() if x != k})
    for k in ("from", "until", "day"):
        for v in ("12", 1.5, True, None, -1, [1]):
            bad.append({**good, k: v})
    for v in (1, None, ["d1"], True):
        bad.append({**good, "deployment_id": v})
    bad += [{**good, "extra": 1}, {}, {**good, "ecosystem": "plain"}]
    for b in bad:
        r = w.ops.post("/freezes", b)
        assert r.status_code == 422 and code(r) == "validation_failed", (b, r.status_code, r.text[:100])
    for raw in (b"[]", b"null", b"{", b"1"):
        assert w.ops.post("/freezes", raw=raw).status_code == 422
    assert w.summary()["day"] == 0
    expect(w.ops.post("/freezes", good), 201)


def test_freeze_authorization_and_ownership(w):
    expect(w.freeze("d1", 5, 6, 1, caller=w.anon), 401, "unauthenticated")
    expect(w.freeze("d1", 5, 6, 1, caller=Caller("nope", w.http)), 401, "unauthenticated")
    expect(w.freeze("d1", 5, 6, 1, caller=w.feed), 403, "forbidden")
    expect(w.freeze("d1", 5, 6, 1, caller=w.scanner), 403, "forbidden")
    # role check precedes the body
    expect(w.feed.post("/freezes", {"junk": 1}), 403, "forbidden")
    # team: own deployment 201, another team's deployment and unknown ids are 404 (not 403)
    expect(w.freeze("d1", 5, 6, 1, caller=w.teams["t1"]), 201)
    expect(w.freeze("d2", 5, 6, 1, caller=w.teams["t1"]), 404, "not_found")
    expect(w.freeze("zz", 5, 6, 1, caller=w.teams["t1"]), 404, "not_found")
    expect(w.freeze("d1", 5, 6, 1, caller=w.teams["t2"]), 404, "not_found")
    # ops: any deployment, unknown is 404
    expect(w.freeze("d2", 5, 6, 1, caller=w.ops), 201)
    expect(w.freeze("zz", 5, 6, 1, caller=w.ops), 404, "not_found")
    # body validation precedes the 404 on the deployment (§4: ids in the *path* come first, body next)
    expect(w.ops.post("/freezes", {"deployment_id": "zz", "from": 5, "until": 2, "day": 1}), 422, "validation_failed")


@pytest.mark.ambiguous
def test_freeze_unknown_deployment_vs_stale_time_order(w):
    """the deployment is referenced in the body: is the 404 a 'state' check (after stale_time) or earlier?"""
    expect(w.release("libz", "1.0.0", 5), 201)
    r = w.ops.post("/freezes", {"deployment_id": "zz", "from": 5, "until": 6, "day": 1})
    assert r.status_code in (404, 409), r.text


def test_freeze_idempotency(w):
    b = {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}
    r1 = expect(w.ops.post("/freezes", b, k="fk1"), 201)
    r2 = w.ops.post("/freezes", b, k="fk1")
    assert (r2.status_code, r2.json()) == (201, r1.json())
    expect(w.ops.post("/freezes", {**b, "until": 16}, k="fk1"), 409, "idempotency_key_reuse")
    expect(w.ops.post("/freezes", {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}, k="fk1"), 201)
    expect(w.ops.post("/freezes", b, k=None), 422, "validation_failed")
    expect(w.ops.post("/freezes", b, k=""), 422, "validation_failed")
    expect(w.ops.post("/freezes", b, k="y" * 201), 422, "validation_failed")
    expect(w.ops.post("/freezes", b, k="y" * 200), 201)
    # a refusal is repeated too (foreign deployment, as t2)
    a = w.teams["t2"].post("/freezes", b, k="fk9")
    assert a.status_code == 404
    a2 = w.teams["t2"].post("/freezes", b, k="fk9")
    assert a2.status_code == 404 and a2.json() == a.json()
    # the same key used by a different caller is independent (keys are scoped to the caller)
    c = w.teams["t1"].post("/freezes", b, k="fk1")
    assert c.status_code == 201
    # replay is recognised after the day moved on
    expect(w.release("libz", "1.0.0", 50), 201)
    r3 = w.ops.post("/freezes", b, k="fk1")
    assert (r3.status_code, r3.json()) == (201, r1.json())
    # key reused on another path
    expect(w.feed.post("/yanks", {"package": "libz", "version": "1.0.0", "day": 50}, k="fk1"), 409, "idempotency_key_reuse") \
        if False else None


def test_freeze_blocks_plan_upgrades_on_frozen_days_only(w):
    for v in ("1.0.0", "1.2.0"):
        expect(w.release("libz", v, 0), 201)
    expect(w.advise("A1", ranges=[{"introduced": None, "fixed": "1.2.0"}], sev=95), 201)
    for d in ("d1", "d2", "d3"):
        expect(w.scan(d, {"libz": "1.0.0"}), 200)
    expect(w.freeze("d3", 3, 5, day=1), 201)        # d3: windows are every day
    expect(w.freeze("d3", 9, 9, day=1), 201)        # a second freeze: union of both
    # no plan carries out anything the service sees, so every day is asked afresh
    got = {}
    for day in range(2, 11):
        ups = plan_ups(w, day, 10)
        got[day] = sorted(u["deployment_id"] for u in ups)
    for day in range(2, 11):
        in_win = {"d1": day % 7 in (0, 3), "d2": day % 7 in (1, 4), "d3": True}
        frozen = {"d3"} if day in (3, 4, 5, 9) else set()
        want = sorted(d for d, ok in in_win.items() if ok and d not in frozen)
        assert got[day] == want, (day, got[day], want)


def test_freeze_leaves_other_deployments_and_exposures_alone(w):
    expect(w.release("libz", "1.0.0", 0), 201)
    expect(w.advise("A1", ranges=[{"introduced": None, "fixed": "1.0.1"}], sev=95), 201) if False else None
    expect(w.release("libz", "1.1.0", 0), 201)
    expect(w.advise("A1", ranges=[{"introduced": None, "fixed": "1.1.0"}], sev=95), 201)
    expect(w.scan("d3", {"libz": "1.0.0"}), 200)
    expect(w.scan("d1", {"libz": "1.0.0"}), 200)
    before = (w.summary(), w.all_exposures())
    expect(w.freeze("d3", 0, 100, day=0), 201)
    assert (w.summary(), w.all_exposures()) == before
    # d1 (windows 0 and 3) is not frozen: day 0 plans its upgrade, d3's is skipped
    ups = plan_ups(w, 0, 5)
    assert [(u["deployment_id"], u["version"]) for u in ups] == [("d1", "1.1.0")]


def test_frozen_deployment_is_skipped_even_if_a_slot_is_free_and_rule4_holds(w):
    """rule 4 applies to upgrades allowed by rule 3: a frozen deployment's upgrade is not allowed"""
    expect(w.release("libz", "1.0.0", 0), 201)
    expect(w.release("libz", "1.1.0", 0), 201)
    expect(w.advise("A1", ranges=[{"introduced": None, "fixed": "1.1.0"}], sev=95), 201)
    expect(w.scan("d3", {"libz": "1.0.0"}), 200)
    expect(w.freeze("d3", 2, 2, day=0), 201)
    assert plan_ups(w, 2, 3) == []
    ups = plan_ups(w, 3, 3)
    assert [u["deployment_id"] for u in ups] == ["d3"]


def test_freeze_day_raises_highest_day(w):
    expect(w.freeze("d1", 40, 41, day=30), 201)
    expect(w.release("libz", "1.0.0", 29), 409, "stale_time")
    expect(w.release("libz", "1.0.0", 30), 201)
