"""R4 — plans under requirements: rule 3 (simultaneous upgrades; requirements of and on upgraded packages) and
the replaced rule 4.  Independent feasibility checker = refmodel3.check_plan3 (brute force over sets)."""
import random

import pytest

from lib3 import *
from refmodel3 import Model3
import vers


def mirror(w, rel_list, scans, advs, flags=()):
    """build the same facts in a Model3"""
    m = Model3(w.body)
    for eco, p, v, reqs in rel_list:
        assert m.release3(eco, p, v, 0, [(x["package"], x["range"]) for x in reqs])[0] == 201
    for aid, eco, p, rg, sev in advs:
        assert m.advise(aid, eco, p, rg, sev, 100, 0)[0] == 201
    for dep, pk in scans:
        assert m.scan(dep, [(e, p, v) for (e, p), v in pk.items()], 0)[0] == 200
    return m


def build(rels, advs, scans, deps=None):
    w = World(deps or wide(3))
    for eco, p, v, reqs in rels:
        expect(rel(w, p, v, 0, eco=eco, requires=reqs), 201)
    for aid, eco, p, rg, sev in advs:
        expect(w.advise(aid, pkg=p, ranges=rg, sev=sev, lik=100, day=0, eco=eco), 201)
    for dep, pk in scans:
        expect(w.scan(dep, {k: v for k, v in pk.items()}, 0), 200)
    return w, mirror(w, rels, scans, advs)


def as_set(plan):
    return sorted((u["deployment_id"], u["package"], u["version"]) for u in plan["upgrades"])


def spec_rels():
    out = [("wren", "libz", v, []) for v in ("1.0.0", "1.1.0", "2.0.0")]
    out += [("wren", "api", "1.0.0", [rq("libz", None, "1.1.0")]), ("wren", "worker", "1.0.0", [rq("libz", None, "1.1.0")]),
            ("wren", "api", "2.0.0", [rq("libz", "1.1.0", None)]), ("wren", "worker", "2.0.0", [rq("libz", "1.1.0", "2.0.0")])]
    return out


SPEC_ADV = [("A1", "wren", "libz", [{"introduced": None, "fixed": "1.1.0"}], 80)]
SPEC_SCAN = [("d1", {("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0", ("wren", "worker"): "1.0.0"})]


def test_spec_example_three_slots_closes_it():
    w, m = build(spec_rels(), SPEC_ADV, SPEC_SCAN)
    plan = expect(w.plan(0, 3), 201).json()["plan"]
    assert as_set(plan) == [("d1", "api", "2.0.0"), ("d1", "libz", "1.1.0"), ("d1", "worker", "2.0.0")]
    assert m.check_plan3(0, 3, plan["upgrades"]) == []


@pytest.mark.parametrize("slots", [4, 5, 100])
def test_spec_example_more_slots(slots):
    w, m = build(spec_rels(), SPEC_ADV, SPEC_SCAN)
    plan = expect(w.plan(0, slots), 201).json()["plan"]
    assert as_set(plan) == [("d1", "api", "2.0.0"), ("d1", "libz", "1.1.0"), ("d1", "worker", "2.0.0")]


@pytest.mark.parametrize("slots", [0, 1, 2])
def test_spec_example_too_few_slots_may_stay_open_but_stays_legal(slots):
    w, m = build(spec_rels(), SPEC_ADV, SPEC_SCAN)
    plan = expect(w.plan(0, slots), 201).json()["plan"]
    assert m.check_plan3(0, slots, plan["upgrades"]) == []
    # no partial move that breaks a requirement; libz 2.0.0 is never legal here
    assert ("d1", "libz", "2.0.0") not in as_set(plan)
    assert ("d1", "libz", "1.1.0") not in as_set(plan)       # without both clients moved it would break them


def test_requirement_on_upgraded_package_blocks_a_lone_upgrade():
    """api 1.0.0 needs libz < 2.0.0; advisory covers libz < 1.1.0; versions 1.1.0 and 2.0.0 exist."""
    rels = [("wren", "libz", v, []) for v in ("1.0.0", "1.1.0", "2.0.0")] + [("wren", "api", "1.0.0", [rq("libz", "1.0.0", "2.0.0")])]
    w, m = build(rels, SPEC_ADV, [("d1", {("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0"})])
    plan = expect(w.plan(0, 1), 201).json()["plan"]
    assert as_set(plan) == [("d1", "libz", "1.1.0")]        # the oldest closing version allowed, not 2.0.0


def test_requirement_of_upgraded_package_must_hold_after():
    """api 2.0.0 requires libz >= 3.0.0 which the deployment does not run: api cannot move; advisory is on api."""
    rels = [("wren", "api", "1.0.0", []), ("wren", "api", "2.0.0", [rq("libz", "3.0.0", None)]), ("wren", "libz", "1.0.0", [])]
    adv = [("A1", "wren", "api", [{"introduced": None, "fixed": "2.0.0"}], 80)]
    w, m = build(rels, adv, [("d1", {("wren", "api"): "1.0.0", ("wren", "libz"): "1.0.0"})])
    assert as_set(expect(w.plan(0, 5), 201).json()["plan"]) == []
    # required package not run at all
    w, m = build(rels + [("wren", "libz", "3.0.0", [])], adv, [("d1", {("wren", "api"): "1.0.0"})])
    assert as_set(expect(w.plan(0, 5), 201).json()["plan"]) == []


def test_new_version_requiring_a_package_that_is_upgraded_in_the_same_plan():
    """api 2.0.0 needs libz >= 1.1.0; libz upgrade is itself closing (advisory) -> both go, simultaneously."""
    rels = [("wren", "libz", "1.0.0", []), ("wren", "libz", "1.1.0", []), ("wren", "api", "1.0.0", [rq("libz", None, "1.1.0")]),
            ("wren", "api", "2.0.0", [rq("libz", "1.1.0", None)])]
    adv = [("A1", "wren", "libz", [{"introduced": None, "fixed": "1.1.0"}], 80), ("A2", "wren", "api", [{"introduced": None, "fixed": "2.0.0"}], 50)]
    w, m = build(rels, adv, [("d1", {("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0"})])
    plan = expect(w.plan(0, 2), 201).json()["plan"]
    assert as_set(plan) == [("d1", "api", "2.0.0"), ("d1", "libz", "1.1.0")]
    w, m = build(rels, adv, [("d1", {("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0"})])
    plan = expect(w.plan(0, 1), 201).json()["plan"]
    assert m.check_plan3(0, 1, plan["upgrades"]) == [] and plan["upgrades"] == []   # neither alone is legal


def test_unrelated_existing_broken_requirement_does_not_block():
    """worker already violates its requirement (needs missing pkg); upgrading libz alone is still fine."""
    rels = [("wren", "libz", "1.0.0", []), ("wren", "libz", "1.1.0", []), ("wren", "worker", "1.0.0", [rq("missing", "1.0.0", None)])]
    w, m = build(rels, SPEC_ADV, [("d1", {("wren", "libz"): "1.0.0", ("wren", "worker"): "1.0.0"})])
    assert as_set(expect(w.plan(0, 1), 201).json()["plan"]) == [("d1", "libz", "1.1.0")]


def test_requirement_on_upgraded_package_from_a_package_not_run_is_ignored():
    rels = [("wren", "libz", "1.0.0", []), ("wren", "libz", "1.1.0", []), ("wren", "api", "1.0.0", [rq("libz", None, "1.1.0")])]
    w, m = build(rels, SPEC_ADV, [("d1", {("wren", "libz"): "1.0.0"})])          # api released but not run
    assert as_set(expect(w.plan(0, 1), 201).json()["plan"]) == [("d1", "libz", "1.1.0")]


def test_requirements_are_per_deployment():
    """d1 runs api 1.0.0 (needs libz<1.1.0) and may not move libz; d2 runs no api and may."""
    rels = [("wren", "libz", "1.0.0", []), ("wren", "libz", "1.1.0", []), ("wren", "api", "1.0.0", [rq("libz", None, "1.1.0")])]
    w, m = build(rels, SPEC_ADV, [("d1", {("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0"}), ("d2", {("wren", "libz"): "1.0.0"})])
    assert as_set(expect(w.plan(0, 5), 201).json()["plan"]) == [("d2", "libz", "1.1.0")]


def test_other_ecosystem_same_name_does_not_satisfy_a_requirement():
    """api(wren) requires libz in wren; deployment runs libz only in crane."""
    rels = [("wren", "api", "1.0.0", []), ("wren", "api", "2.0.0", [rq("libz", "1.0.0", None)]), ("crane", "libz", "1.0", [])]
    adv = [("A1", "wren", "api", [{"introduced": None, "fixed": "2.0.0"}], 80)]
    w, m = build(rels, adv, [("d1", {("wren", "api"): "1.0.0", ("crane", "libz"): "1.0"})])
    assert as_set(expect(w.plan(0, 3), 201).json()["plan"]) == []


def test_requirement_range_follows_ecosystem_order_for_upgrades():
    """heron: 1.0 == 1.0.0 as versions, so libz 1.0.0 satisfies 'introduced 1.0'"""
    rels = [("heron", "libz", "1.0.0", []), ("heron", "libz", "1.1", []), ("heron", "api", "1.0", []),
            ("heron", "api", "2.0", [rq("libz", "1.0", "1.1")])]
    adv = [("A1", "heron", "api", [{"introduced": None, "fixed": "2.0"}], 80)]
    w, m = build(rels, adv, [("d1", {("heron", "api"): "1.0", ("heron", "libz"): "1.0.0"})])
    assert as_set(expect(w.plan(0, 1), 201).json()["plan"]) == [("d1", "api", "2.0")]


def test_frozen_or_out_of_window_deployment_with_set():
    deps = default_reset([{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [1]},
                          {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0]}])
    w, m = build(spec_rels(), SPEC_ADV, [("d1", SPEC_SCAN[0][1]), ("d2", SPEC_SCAN[0][1])], deps)
    p = expect(w.plan(0, 3), 201).json()["plan"]
    assert as_set(p) == [("d2", "api", "2.0.0"), ("d2", "libz", "1.1.0"), ("d2", "worker", "2.0.0")]
    expect(w.freeze("d1", 1, 1, 0), 201)
    m.freeze("d1", 1, 1, 0)
    p = expect(w.plan(1, 3), 201).json()["plan"]
    assert p["upgrades"] == []


def test_yanked_target_is_not_used_in_a_set():
    w, m = build(spec_rels(), SPEC_ADV, SPEC_SCAN)
    expect(w.yank("api", "2.0.0", 0, eco="wren"), 200)
    m.yank("wren", "api", "2.0.0", 0)
    p = expect(w.plan(0, 3), 201).json()["plan"]
    assert m.check_plan3(0, 3, p["upgrades"]) == []
    assert ("d1", "api", "2.0.0") not in as_set(p)


def test_slots_shared_across_deployments_for_sets():
    """two deployments need the same trio; wren upgrades to the same version share slots -> 3 slots suffice."""
    w, m = build(spec_rels(), SPEC_ADV, [("d1", SPEC_SCAN[0][1]), ("d2", SPEC_SCAN[0][1])])
    p = expect(w.plan(0, 3), 201).json()["plan"]
    assert len(p["upgrades"]) == 6 and m.check_plan3(0, 3, p["upgrades"]) == []
    p = expect(w.plan(1, 2), 201).json()["plan"]
    assert m.check_plan3(1, 2, p["upgrades"]) == []


def test_at_most_one_upgrade_per_package_and_set_fewest_not_required_of_service():
    """api needs a companion: service plan with 2 slots may use fewer than slots only when nothing fits (rule 4)."""
    rels = [("wren", "libz", "1.0.0", []), ("wren", "libz", "1.1.0", []), ("wren", "api", "1.0.0", [rq("libz", None, "1.1.0")]),
            ("wren", "api", "1.1.0", [rq("libz", "1.1.0", None)])]
    adv = [("A1", "wren", "libz", [{"introduced": None, "fixed": "1.1.0"}], 80)]
    w, m = build(rels, adv, [("d1", {("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0"})])
    for slots, n in ((1, 0), (2, 2), (3, 2)):
        w2, m2 = build(rels, adv, [("d1", {("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0"})])
        plan = expect(w2.plan(0, slots), 201).json()["plan"]
        assert len(plan["upgrades"]) == n and m2.check_plan3(0, slots, plan["upgrades"]) == [], (slots, plan)


def test_rule4_two_deployments_one_set_each_slots_left_over():
    """3 slots: d1's trio fills them; d2 gets nothing. 4 slots: d2 still can't fit a trio -> may stay open;
    but if d2 needs only one upgrade, a spare slot must be used."""
    w, m = build(spec_rels(), SPEC_ADV, [("d1", SPEC_SCAN[0][1]), ("d3", {("wren", "libz"): "1.0.0"})])
    p = expect(w.plan(0, 4), 201).json()["plan"]
    assert m.check_plan3(0, 4, p["upgrades"]) == []
    assert len(p["upgrades"]) == 4   # trio on d1 (3 slots) + libz 1.1.0 on d3 shares the slot of d1's libz 1.1.0? shared => 3 slots total
