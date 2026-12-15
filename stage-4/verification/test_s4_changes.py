"""Partial deployment changes carry every omitted field forward (per deployment, per field),
for current reads, as_of reads and known views, in either order."""
import pytest
from lib import expect
from lib4 import basic, LIBZ_RANGE


def dep_view(w, dep, **params):
    r = w.ops.get(f"/deployments/{dep}", params=params or None)
    expect(r, 200)
    d = r.json()["deployment"]
    return d["criticality"], d["windows"]


@pytest.mark.parametrize("order", ["windows_first", "crit_first", "alternating"])
def test_partial_changes_carry_forward(order):
    w = basic()
    dep = w.body["deployments"][0]["deployment_id"]
    base_c, base_w = dep_view(w, dep)
    steps = {
        "windows_first": [(2, {"windows": [1, 5]}), (4, {"criticality": 1}), (6, {"criticality": 5})],
        "crit_first": [(2, {"criticality": 1}), (4, {"windows": [2, 6]}), (6, {"criticality": 4})],
        "alternating": [(2, {"windows": [1, 5]}), (4, {"criticality": 2}), (6, {"windows": [0, 3]}), (8, {"criticality": 3})],
    }[order]
    want = {-1: (base_c, base_w)}
    c, ws = base_c, base_w
    hist = []
    for day, f in steps:
        expect(w.change(dep, day, **f), 200)
        c = f.get("criticality", c)
        ws = sorted(f.get("windows", ws))
        hist.append((day, (c, ws)))
    cur = hist[-1][1]
    assert dep_view(w, dep) == cur
    top = steps[-1][0]
    for a in range(0, top + 1):
        exp = (base_c, base_w)
        for day, st in hist:
            if day <= a:
                exp = st
        assert dep_view(w, dep, as_of=a) == exp, f"as_of={a}"
        # a known view cut between the changes sees only requests accepted before the first later day
        for k in range(a, top + 1):
            kexp = (base_c, base_w)
            for day, st in hist:
                if day <= k:
                    kexp = st
            # `known` limits which requests exist; as_of reads the day within that world
            e2 = (base_c, base_w)
            for day, st in hist:
                if day <= min(a, k):
                    e2 = st
            assert dep_view(w, dep, as_of=a, known=k) == e2, f"as_of={a} known={k}"
    # an untouched deployment keeps its reset values
    other = w.body["deployments"][1]
    assert dep_view(w, other["deployment_id"], as_of=top) == (other["criticality"], sorted(other["windows"]))


def test_partial_change_after_windows_change_survives_restart_view_and_plan_windows():
    """the planner may only upgrade on the deployment's current windows"""
    w = basic()
    dep = w.body["deployments"][0]["deployment_id"]
    _, base_w = dep_view(w, dep)
    expect(w.advise("A1", ranges=LIBZ_RANGE, sev=90, day=0), 201)
    expect(w.scan(dep, {"libz": "1.0.0"}, 0), 200)
    # a window that excludes weekday 5, then one that includes it, then a partial change
    expect(w.change(dep, 1, windows=[5]), 200)
    expect(w.change(dep, 2, criticality=1), 200)
    assert dep_view(w, dep)[1] == [5]
    r = w.plan(5, 3)
    expect(r, 201)
    ups = r.json()["plan"]["upgrades"]
    assert any(u["deployment_id"] == dep for u in ups), ups          # weekday 5 is inside the carried [5]
    r = w.plan(6, 3)
    expect(r, 201)
    assert not any(u["deployment_id"] == dep for u in r.json()["plan"]["upgrades"])
