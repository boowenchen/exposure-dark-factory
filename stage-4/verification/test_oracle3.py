"""Self-check of the stage-3 reference model against hand-derived cases (no service needed)."""
from lib import default_reset
from refmodel3 import Model3


def world(wins=(0, 1, 2, 3, 4, 5, 6)):
    return Model3(default_reset([{"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": list(wins)},
                                 {"deployment_id": "d2", "team_id": "t1", "criticality": 1, "windows": list(wins)}]))


def rng(i, f):
    return {"introduced": i, "fixed": f}


def spec_world():
    m = world()
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        assert m.release3("wren", "libz", v, 0)[0] == 201
    assert m.release3("wren", "api", "1.0.0", 0, [("libz", rng("1.0.0", "1.1.0"))])[0] == 201
    assert m.release3("wren", "worker", "1.0.0", 0, [("libz", rng("1.0.0", "1.1.0"))])[0] == 201
    assert m.release3("wren", "api", "2.0.0", 0, [("libz", rng("1.1.0", None))])[0] == 201
    assert m.release3("wren", "worker", "2.0.0", 0, [("libz", rng("1.1.0", "2.0.0"))])[0] == 201
    assert m.advise("A1", "wren", "libz", [rng(None, "1.1.0")], 80, 100, 0)[0] == 201
    assert m.scan("d1", [("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0"), ("wren", "worker", "1.0.0")], 0)[0] == 200
    return m


def U(dep, p, v):
    return {"deployment_id": dep, "ecosystem": "wren", "package": p, "version": v}


def test_spec_example_three_slots_must_close_two_may_stay_open():
    m = spec_world()
    assert m.rows()[0]["via"] == ["api", "worker"]
    full = [U("d1", "api", "2.0.0"), U("d1", "worker", "2.0.0"), U("d1", "libz", "1.1.0")]
    assert m.check_plan3(0, 3, full) == []
    assert m.check_plan3(0, 3, []) != []            # rule 4
    assert m.check_plan3(0, 2, []) == []            # no set fits in two
    assert m.check_plan3(0, 3, [U("d1", "libz", "2.0.0")]) != []   # breaks worker (and api 1.0.0)
    assert m.check_plan3(0, 3, [U("d1", "libz", "1.1.0")]) != []   # clients still require below 1.1.0
    assert m.check_plan3(0, 3, full[:2]) != []        # libz 1.0.0 outside api/worker 2.0.0 ranges
    ups, amb = m.baseline3(0, 3)
    assert sorted((u["package"], u["version"]) for u in ups) == [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")]
    assert not amb
    assert m.baseline3(0, 2)[0] == []


def test_via_cycles_diamonds():
    m = world()
    for p in "abcd":
        m.release3("wren", p, "1.0.0", 0, [])
    m = world()
    m.release3("wren", "a", "1.0.0", 0, [("b", rng(None, None)), ("c", rng(None, None))])
    m.release3("wren", "b", "1.0.0", 0, [("d", rng(None, None))])
    m.release3("wren", "c", "1.0.0", 0, [("d", rng(None, None))])
    m.release3("wren", "d", "1.0.0", 0, [])
    m.release3("wren", "x", "1.0.0", 0, [("y", rng(None, None))])
    m.release3("wren", "y", "1.0.0", 0, [("x", rng(None, None))])
    pk = {("wren", p): "1.0.0" for p in "abcdxy"}
    assert m.via(pk, "wren", "d") == ["a"]
    assert m.via(pk, "wren", "a") == ["a"]
    assert m.via(pk, "wren", "x") == []           # cycle without a top-level
    del pk[("wren", "a")]
    assert m.via(pk, "wren", "d") == ["b", "c"]   # b, c are now top-level


def test_as_of_history():
    m = world()
    m.release3("plain", "libz", "1.0.0", 0); m.release3("plain", "libz", "1.1.0", 0)
    m.advise("A1", "plain", "libz", [rng(None, "1.1.0")], 80, 100, 2)
    m.scan("d1", [("plain", "libz", "1.0.0")], 3)
    m.flag("A1", 5)
    m.scan("d1", [("plain", "libz", "1.1.0")], 8)
    assert m.summary_at(2)["open_exposures"] == 0
    assert m.summary_at(4)["risk"] == 2 * 80 and m.summary_at(4)["day"] == 4
    assert m.summary_at(5)["risk"] == 2 * 80 * 10
    assert m.summary_at(8)["open_exposures"] == 0
    assert m.rows_at(6)[0]["exploited"] is True and m.rows_at(4)[0]["exploited"] is False
    assert m.deployment_at("d1", 2)["last_scan_day"] is None
    assert m.deployment_at("d1", 7)["packages"][0]["version"] == "1.0.0"
    assert m.deployment_at("d1", 8)["last_scan_day"] == 8
