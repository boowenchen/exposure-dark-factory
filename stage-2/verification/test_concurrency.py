"""R13 — 50 concurrent requests must serialize correctly and stay under 1 s."""
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from lib import *

N = 50


def blast(fn, n=N):
    """Run fn(i) from n threads released at once; returns [(result, seconds)]."""
    bar = threading.Barrier(n)

    def run(i):
        bar.wait()
        t = time.monotonic()
        r = fn(i)
        return r, time.monotonic() - t
    with ThreadPoolExecutor(n) as ex:
        return list(ex.map(run, range(n)))


def clients(token, n=N):
    return [Caller(token) for _ in range(n)]


def statuses(res):
    out = {}
    for r, _ in res:
        out[r.status_code] = out.get(r.status_code, 0) + 1
    return out


def slowest(res):
    return max(t for _, t in res)


def test_same_release_50_ways_exactly_one_wins(w):
    cs = clients(FEED)
    res = blast(lambda i: cs[i].post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}))
    assert statuses(res) == {201: 1, 409: 49}, statuses(res)
    assert {code(r) for r, _ in res if r.status_code == 409} == {"already_released"}
    assert slowest(res) < 1.0


def test_same_key_same_body_50_ways_one_effect_all_same_answer(w):
    cs = clients(FEED); k = key()
    res = blast(lambda i: cs[i].post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, k=k))
    assert statuses(res) == {201: 50}, statuses(res)
    assert len({r.text for r, _ in res}) == 1 or len({str(r.json()) for r, _ in res}) == 1
    expect(w.release("libz", "1.0.0"), 409, "already_released")


def test_same_key_different_bodies_exactly_one_wins(w):
    cs = clients(FEED); k = key()
    res = blast(lambda i: cs[i].post("/releases", {"package": "libz", "version": f"1.0.{i}", "day": 0}, k=k))
    st = statuses(res)
    assert st == {201: 1, 409: 49}, st
    assert {code(r) for r, _ in res if r.status_code == 409} == {"idempotency_key_reuse"}


def test_plans_same_day_one_wins(w):
    cs = clients(OPS)
    res = blast(lambda i: cs[i].post("/plans", {"day": 3, "slots": i % 5}))
    assert statuses(res) == {201: 1, 409: 49}, statuses(res)
    assert {code(r) for r, _ in res if r.status_code == 409} == {"already_planned"}


def test_one_token_claimed_50_ways(w):
    cs = clients(OPS)
    res = blast(lambda i: cs[i].post("/tokens", {"team_id": "t1" if i % 2 else "t2", "token": "contested", "day": 0}))
    assert statuses(res) == {200: 1, 409: 49}, statuses(res)
    assert {code(r) for r, _ in res if r.status_code == 409} == {"token_taken"}
    # exactly one team can use it
    ok = [Caller("contested", w.http).get(f"/deployments/{d}").status_code for d in ("d1", "d2")]
    assert sorted(ok) == [200, 404]


def test_exploited_once(w):
    w.advise("A1")
    cs = clients(FEED)
    res = blast(lambda i: cs[i].post("/advisories/A1/exploited", {"day": i}))
    st = statuses(res)
    assert st.get(200) == 1, st
    # the other outcomes are already_exploited or stale_time only
    assert {code(r) for r, _ in res if r.status_code == 409} <= {"already_exploited", "stale_time"}
    won = w.ops.get("/advisories/A1").json()["advisory"]["exploited_day"]
    assert won is not None


def test_day_is_monotone_under_races(w):
    cs = clients(FEED)
    res = blast(lambda i: cs[i].post("/releases", {"package": "libz", "version": f"1.{i}.0", "day": i}))
    # every accepted request's day is >= every earlier accepted one; the final highest = max accepted
    accepted = [i for i, (r, _) in enumerate(res) if r.status_code == 201]
    assert accepted
    assert w.summary()["day"] == max(accepted)
    for i, (r, _) in enumerate(res):
        if r.status_code == 409:
            assert code(r) == "stale_time"


def test_mixed_load_reads_and_writes_stay_consistent_and_fast(w):
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        w.release("libz", v)
    w.advise("A1", ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}])
    scan, ops = clients(SCAN), clients(OPS)

    def one(i):
        d = ("d1", "d2", "d3")[i % 3]
        if i % 5 == 0:
            return scan[i].post(f"/deployments/{d}/scans", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]})
        if i % 5 == 1:
            return ops[i].get("/summary")
        if i % 5 == 2:
            return ops[i].get("/exposures", params={"limit": 3})
        if i % 5 == 3:
            return ops[i].get(f"/deployments/{d}")
        return ops[i].post("/deployments/d1/changes", {"day": 0, "criticality": 1 + i % 5})
    res = blast(one)
    assert all(r.status_code == 200 for r, _ in res), statuses(res)
    assert slowest(res) < 1.0, slowest(res)
    s = w.summary()
    assert s["open_exposures"] == len(w.all_exposures()) == 3
