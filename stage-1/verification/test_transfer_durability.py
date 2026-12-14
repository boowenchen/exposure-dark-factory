"""R11 durability, R12 state transfer."""
import copy
import random

import pytest

from lib import *
from test_model_diff import gen_reset, rand_ranges, rand_version


def build_state(w, seed=7):
    rng = random.Random(seed)
    for p in ("libz", "libq"):
        for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0"):
            w.release(p, v, day=1)
    w.advise("A1", day=2, ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}], sev=95)
    w.advise("A2", pkg="libq", day=2, ranges=[{"introduced": None, "fixed": "2.0.0"}], sev=45)
    w.scan("d1", {"libz": "1.0.0", "libq": "1.1.0"}, day=3)
    w.scan("d2", {"libz": "1.1.0"}, day=3)
    w.flag("A1", day=4)
    w.change("d3", day=4, criticality=5)
    w.ops.post("/tokens", {"team_id": "t1", "token": "xfer-t1", "day": 5})
    w.ops.post("/tokens", {"role": "scanner", "token": "xfer-scan", "day": 5})
    w.scanner = Caller("xfer-scan", w.http)
    w.teams["t1"] = Caller("xfer-t1", w.http)
    plan = w.plan(7, 5).json()
    return plan


def observe(w):
    obs = {"summary": w.summary(), "exposures": w.all_exposures(page=500),
           "deps": {d: w.ops.get(f"/deployments/{d}").json() for d in ("d1", "d2", "d3")},
           "adv": {a: w.ops.get(f"/advisories/{a}").json() for a in ("A1", "A2")},
           "t1": w.all_exposures(w.teams["t1"], page=500)}
    return obs


def test_export_import_round_trip(w):
    plan = build_state(w)
    k = key()
    first = w.release("libz", "9.0.0", day=7, k=k)
    before = observe(w)
    doc = w.http.get("/_test/export")
    assert doc.status_code == 200
    doc = doc.json()
    # wipe with a different fleet, then import
    w.reset(default_reset([{"deployment_id": "zz", "team_id": "t1", "criticality": 1, "windows": [0]}]))
    assert w.summary()["day"] == 0
    r = w.http.post("/_test/import", json=doc)
    assert r.status_code == 204, r.text
    # the importing service behaves as the exporter would have
    after = observe(Caller(OPS, w.http) and w)
    assert after == before
    # old and new tokens as before
    expect(Caller("tt-t1", w.http).get("/deployments/d1"), 401, "unauthenticated")
    expect(Caller(SCAN, w.http).post("/deployments/d1/scans", {"day": 7, "packages": []}), 401, "unauthenticated")
    # day, plans, idempotency, token history survive
    expect(w.release("libz", "9.0.1", day=6), 409, "stale_time")
    expect(w.plan(7, 5), 409, "already_planned")
    again = w.feed.post("/releases", {"package": "libz", "version": "9.0.0", "day": 7}, k=k)
    assert (again.status_code, again.json()) == (first.status_code, first.json())
    expect(w.ops.post("/tokens", {"team_id": "t2", "token": "tt-t1", "day": 7}), 409, "token_taken")
    expect(w.ops.post("/tokens", {"team_id": "t2", "token": "xfer-t1", "day": 7}), 409, "token_taken")


def test_export_is_stable_and_pure(w):
    build_state(w)
    a = w.http.get("/_test/export").json()
    b = w.http.get("/_test/export").json()
    assert a == b


def test_import_after_import_continues_to_work(w):
    build_state(w)
    doc = w.http.get("/_test/export").json()
    assert w.http.post("/_test/import", json=doc).status_code == 204
    expect(w.release("libz", "9.9.9", day=9), 201)
    w.scan("d1", {"libz": "9.9.9"}, day=9)
    doc2 = w.http.get("/_test/export").json()
    w.reset(w.body)
    assert w.http.post("/_test/import", json=doc2).status_code == 204
    assert w.ops.get("/deployments/d1").json()["deployment"]["packages"][0]["version"] == "9.9.9"


@pytest.mark.parametrize("junk", [b"", b"{", b"null", b"[]", b"1", b'"x"', b"{}", b'{"teams":[]}',
                                  b'{"a":1,"b":[1,2,3]}'])
def test_import_rejects_garbage_and_changes_nothing(w, junk):
    build_state(w)
    before = observe(w)
    r = w.http.post("/_test/import", content=junk, headers={"Content-Type": "application/json"})
    assert r.status_code == 422 and code(r) == "validation_failed", (r.status_code, r.text[:200])
    assert observe(w) == before


def test_import_rejects_a_reset_body_and_mangled_exports(w):
    build_state(w)
    before = observe(w)
    foreign = w.body
    r = w.http.post("/_test/import", json=foreign)
    assert r.status_code == 422, r.text[:200]
    assert observe(w) == before
    doc = w.http.get("/_test/export").json()
    rng = random.Random(3)
    rejected = 0
    for i in range(12):
        bad = copy.deepcopy(doc)
        # delete a random top-level key, or replace it with a wrong type
        k = rng.choice(sorted(bad))
        if rng.random() < 0.5:
            del bad[k]
        else:
            bad[k] = rng.choice(["x", 5, None, [], {"zz": 1}])
        r = w.http.post("/_test/import", json=bad)
        assert r.status_code in (204, 422), r.status_code
        if r.status_code == 422:
            rejected += 1
            assert observe(w) == before
        else:
            # accepted: restore the exporting state for the next round
            assert w.http.post("/_test/import", json=doc).status_code == 204
    assert rejected >= 6, f"only {rejected}/12 mangled documents rejected"
    assert observe(w) == before or w.http.post("/_test/import", json=doc).status_code == 204


def test_export_contains_exposures_after_reset_of_other_world(w):
    build_state(w)
    doc = w.http.get("/_test/export").json()
    w.reset(w.body)
    assert w.all_exposures() == []
    assert w.http.post("/_test/import", json=doc).status_code == 204
    assert len(w.all_exposures()) > 0


# ---- durability: every acknowledged response stays true after SIGKILL -------------------

def test_state_survives_sigkill_and_every_ack_stays_true(w, restart):
    plan = build_state(w)
    for i in range(30):
        w.release("libz", f"3.{i}.0", day=7)
    before = observe(w)
    k = key()
    ack = w.release("libz", "4.0.0", day=7, k=k)
    expect(ack, 201)
    restart()
    w2 = lib_world_no_reset()
    after = observe(w2)
    assert after["summary"] == before["summary"]
    assert after["exposures"] == before["exposures"]
    assert after["deps"] == before["deps"] and after["adv"] == before["adv"]
    expect(w2.release("libz", "4.0.0", day=7), 409, "already_released")
    expect(w2.release("libz", "3.29.0", day=7), 409, "already_released")
    expect(w2.plan(7, 5), 409, "already_planned")
    expect(w2.release("libz", "5.0.0", day=6), 409, "stale_time")
    expect(Caller("tt-t1", w2.http).get("/deployments/d1"), 401, "unauthenticated")
    expect(Caller("xfer-t1", w2.http).get("/deployments/d1"), 200)
    expect(w2.ops.post("/tokens", {"team_id": "t2", "token": "xfer-scan", "day": 7}), 409, "token_taken")


def test_repeated_kills_with_acknowledged_writes(w, restart):
    acked = []
    for rnd in range(3):
        for i in range(20):
            v = f"7.{rnd}.{i}"
            r = w.release("libq", v, day=rnd)
            expect(r, 201)
            acked.append(v)
        restart()
        w = lib_world_no_reset()
        for v in acked:
            expect(w.release("libq", v, day=rnd), 409, "already_released")


def test_kill_during_concurrent_writes_never_loses_an_ack(w, restart):
    import threading
    acked, lock = [], threading.Lock()
    stop = threading.Event()

    def writer(n):
        c = Caller(FEED)
        i = 0
        while not stop.is_set():
            i += 1
            v = f"8.{n}.{i}"
            try:
                r = c.post("/releases", {"package": "libz", "version": v, "day": 0})
            except Exception:  # noqa: BLE001
                return
            if r.status_code == 201:
                with lock:
                    acked.append(v)
    ts = [threading.Thread(target=writer, args=(n,)) for n in range(8)]
    for t in ts:
        t.start()
    import time
    time.sleep(1.5)
    restart()
    stop.set()
    for t in ts:
        t.join()
    w2 = lib_world_no_reply()
    lost = [v for v in acked if w2.release("libz", v, 0).status_code != 409]
    assert not lost, f"{len(lost)} acknowledged releases lost, e.g. {lost[:3]} of {len(acked)}"
    assert len(acked) > 10


def lib_world_no_reset():
    """A World bound to the live (already populated) service without resetting it."""
    import httpx
    o = lib.World.__new__(lib.World)
    o.http = httpx.Client(base_url=BASE, timeout=10.0)
    o.feed, o.ops = Caller(FEED, o.http), Caller(OPS, o.http)
    o.scanner = Caller("xfer-scan", o.http)
    o.anon = Caller(None, o.http)
    o.teams = {"t1": Caller("xfer-t1", o.http), "t2": Caller("tt-t2", o.http)}
    o.body = default_reset()
    return o


def lib_world_no_reply():
    return lib_world_no_reset()


import lib  # noqa: E402


def test_kill_during_mixed_concurrent_writes_every_ack_replays_identically(w, restart):
    """Writers of releases, advisories, scans, changes and plans each keep (key, path, body, response)
    for every 2xx answer; after kill -9 + restart each replay returns the identical status and body."""
    import threading
    import time
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        assert w.release("libz", v, 0).status_code == 201
    acked, lock, stop = [], threading.Lock(), threading.Event()

    def writer(n):
        feed, scan, ops = Caller(FEED), Caller(SCAN), Caller(OPS)
        i = 0
        while not stop.is_set():
            i += 1
            k = key()
            kind = (n + i) % 5
            if kind == 0:
                c, path, body = feed, "/releases", {"package": "libq", "version": f"5.{n}.{i}", "day": 0}
            elif kind == 1:
                c, path, body = feed, "/advisories", {"advisory_id": f"X{n}-{i}", "package": "libz",
                                                      "ranges": [{"introduced": None, "fixed": "1.2.0"}],
                                                      "severity": 50, "likelihood": 5, "day": 0}
            elif kind == 2:
                c, path, body = scan, f"/deployments/d{1 + n % 3}/scans", {"day": 0, "packages": [
                    {"package": "libz", "version": "1.0.0"}]}
            elif kind == 3:
                c, path, body = ops, f"/deployments/d{1 + n % 3}/changes", {"day": 0, "criticality": 1 + i % 5}
            else:
                c, path, body = ops, "/tokens", {"team_id": "t1", "token": f"kt-{n}-{i}", "day": 0}
            try:
                r = c.post(path, body, k=k)
            except Exception:  # noqa: BLE001
                return
            if r.status_code in (200, 201):
                with lock:
                    acked.append((c.bearer, path, body, k, r.status_code, r.json()))
    ts = [threading.Thread(target=writer, args=(n,)) for n in range(10)]
    for t in ts:
        t.start()
    time.sleep(2.0)
    restart()
    stop.set()
    for t in ts:
        t.join()
    assert len(acked) > 20
    bad = []
    for tok, path, body, k, st, js in acked:
        # tokens rotated by the burst only matter for t1; replay with the caller's own current token
        who = tok
        if who is None or tok.startswith("tt-"):
            who = OPS
        r = Caller(who).post(path, body, k=k)
        if (r.status_code, r.json()) != (st, js):
            bad.append((path, st, r.status_code))
    assert not bad, f"{len(bad)}/{len(acked)} acknowledged responses not replayed identically, e.g. {bad[:3]}"
