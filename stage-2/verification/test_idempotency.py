"""R10 — §12 retries."""
from lib import *


def test_replay_returns_first_response_for_every_endpoint(w):
    cases = []
    k = key(); r = w.release("libz", "1.0.0", day=1, k=k); cases.append((r, lambda k=k: w.release("libz", "1.0.0", day=1, k=k)))
    k = key(); r = w.advise("A1", day=2, k=k); cases.append((r, lambda k=k: w.advise("A1", day=2, k=k)))
    k = key(); r = w.flag("A1", day=3, k=k); cases.append((r, lambda k=k: w.flag("A1", day=3, k=k)))
    k = key(); r = w.scan("d1", {"libz": "1.0.0"}, day=4, k=k); cases.append((r, lambda k=k: w.scan("d1", {"libz": "1.0.0"}, day=4, k=k)))
    k = key(); r = w.change("d1", day=5, criticality=4) if False else w.ops.post("/deployments/d1/changes", {"day": 5, "criticality": 4}, k=k)
    cases.append((r, lambda k=k: w.ops.post("/deployments/d1/changes", {"day": 5, "criticality": 4}, k=k)))
    k = key(); r = w.ops.post("/tokens", {"team_id": "t1", "token": "idem-t1", "day": 6}, k=k)
    cases.append((r, lambda k=k: w.ops.post("/tokens", {"team_id": "t1", "token": "idem-t1", "day": 6}, k=k)))
    k = key(); r = w.plan(7, 5, k=k); cases.append((r, lambda k=k: w.plan(7, 5, k=k)))
    first_state = (w.summary(), w.all_exposures())
    for first, again in cases:
        assert first.status_code in (200, 201), first.text
        rr = again()
        assert (rr.status_code, rr.json()) == (first.status_code, first.json())
    # a replay changes nothing and does not move the day
    assert (w.summary(), w.all_exposures()) == first_state
    assert w.summary()["day"] == 7


def test_replay_of_a_refusal_returns_the_refusal_even_if_state_changed(w):
    k = key()
    first = w.scan("d1", {"libz": "1.0.0"}, day=0, k=k)
    expect(first, 409, "unknown_release")
    expect(w.release("libz", "1.0.0", day=0), 201)
    again = w.scan("d1", {"libz": "1.0.0"}, day=0, k=k)
    assert (again.status_code, again.json()) == (409, first.json())
    assert w.ops.get("/deployments/d1").json()["deployment"]["packages"] == []
    # a fresh key now succeeds
    expect(w.scan("d1", {"libz": "1.0.0"}, day=0), 200)
    k2 = key()
    expect(w.release("libz", "1.0.0", k=k2), 409, "already_released")
    r = w.release("libz", "1.0.0", k=k2)
    expect(r, 409, "already_released")


def test_replay_before_stale_time(w):
    k = key()
    first = w.release("libz", "1.0.0", day=3, k=k)
    w.release("libz", "2.0.0", day=50)
    again = w.release("libz", "1.0.0", day=3, k=k)
    assert (again.status_code, again.json()) == (201, first.json())
    # a refused-for-stale first response replays too
    k2 = key()
    st = w.release("libz", "3.0.0", day=2, k=k2)
    expect(st, 409, "stale_time")
    again = w.release("libz", "3.0.0", day=2, k=k2)
    expect(again, 409, "stale_time")


def test_key_reuse_different_body_or_path(w):
    k = key()
    expect(w.release("libz", "1.0.0", k=k), 201)
    expect(w.release("libz", "1.0.1", k=k), 409, "idempotency_key_reuse")
    expect(w.release("libz", "1.0.0", day=1, k=k), 409, "idempotency_key_reuse")
    expect(w.advise("A1", k=k), 409, "idempotency_key_reuse")
    expect(w.ops.get("/summary"), 200)
    assert w.summary()["day"] == 0
    # reuse also for an earlier refusal
    k2 = key()
    expect(w.scan("d1", {"libz": "7.7.7"}, k=k2), 409, "unknown_release")
    expect(w.scan("d1", {"libz": "7.7.8"}, k=k2), 409, "idempotency_key_reuse")
    expect(w.scan("d2", {"libz": "7.7.7"}, k=k2), 409, "idempotency_key_reuse")   # same body, other path


def test_body_equivalence_ignores_key_order(w):
    k = key()
    a = w.feed.req("POST", "/releases", raw=b'{"package":"libz","version":"1.0.0","day":0}', k=k)
    b = w.feed.req("POST", "/releases", raw=b'{ "day": 0, "version": "1.0.0", "package": "libz" }', k=k)
    expect(a, 201)
    assert (b.status_code, b.json()) == (201, a.json())


def test_body_equivalence_is_parsed_json_but_values_and_lists_matter(w):
    for pkg_body in (b'{"day":0,"advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.2.0"},{"introduced":null,"fixed":"0.5.0"}],"severity":5,"likelihood":9}',):
        k = key()
        a = w.feed.req("POST", "/advisories", raw=pkg_body, k=k)
        expect(a, 201)
        # nested key order and whitespace differ, list order and values equal: replay
        b = w.feed.req("POST", "/advisories", k=k, raw=b'''{ "likelihood" : 9, "severity":5,
          "ranges":[ {"fixed":"1.2.0","introduced":"1.0.0"}, {"fixed":"0.5.0","introduced":null} ],
          "package":"libz","advisory_id":"A1","day":0 }''')
        assert (b.status_code, b.json()) == (201, a.json())
        # list order differs => different body
        c = w.feed.req("POST", "/advisories", k=k, raw=b'{"day":0,"advisory_id":"A1","package":"libz","ranges":[{"introduced":null,"fixed":"0.5.0"},{"introduced":"1.0.0","fixed":"1.2.0"}],"severity":5,"likelihood":9}')
        expect(c, 409, "idempotency_key_reuse")
        # one value differs => different body
        d = w.feed.req("POST", "/advisories", k=k, raw=pkg_body.replace(b'"severity":5', b'"severity":6'))
        expect(d, 409, "idempotency_key_reuse")


def test_validation_precedes_key_check(w):
    k = key()
    expect(w.release("libz", "1.0.0", k=k), 201)
    expect(w.feed.post("/releases", {"package": "libz", "version": "bad", "day": 0}, k=k), 422, "validation_failed")


def test_keys_are_per_caller_not_per_token(w):
    k = key()
    expect(w.release("libz", "1.0.0", k=k), 201)
    # a different caller using the same key string is a different key space
    expect(w.plan(0, 1, k=k), 201)
    # same caller after its token rotated replays
    expect(w.ops.post("/tokens", {"role": "feed", "token": "feed-r2", "day": 0}), 200)
    again = Caller("feed-r2", w.http).post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, k=k)
    expect(again, 201)
    assert w.ops.get("/summary").json()["day"] == 0


def test_repeat_not_recognized_for_unauthenticated_calls(w):
    k = key()
    expect(w.release("libz", "1.0.0", k=k), 201)
    expect(Caller("bogus", w.http).post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, k=k), 401, "unauthenticated")
    expect(w.ops.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, k=k), 403, "forbidden")


def test_a_replayed_plan_is_not_already_planned(w):
    for v in ("1.0.0", "1.2.0"):
        w.release("libz", v)
    w.advise("A1")
    w.scan("d1", {"libz": "1.0.0"})
    k = key()
    first = w.plan(0, 3, k=k)
    expect(first, 201)
    again = w.plan(0, 3, k=k)
    assert (again.status_code, again.json()) == (201, first.json())
    expect(w.plan(0, 3), 409, "already_planned")
    expect(w.plan(0, 4, k=k), 409, "idempotency_key_reuse")


def test_replay_survives_restart(w, restart):
    k = key()
    first = w.release("libz", "1.0.0", day=4, k=k)
    k2 = key(); refused = w.scan("d1", {"libz": "9.9.9"}, day=5, k=k2)
    expect(refused, 409, "unknown_release")
    restart()
    w2 = Caller(OPS, httpx_client())
    again = Caller(FEED, w2.http).post("/releases", {"package": "libz", "version": "1.0.0", "day": 4}, k=k)
    assert (again.status_code, again.json()) == (first.status_code, first.json())
    r = Caller(SCAN, w2.http).post("/deployments/d1/scans", {"day": 5, "packages": [{"package": "libz", "version": "9.9.9"}]}, k=k2)
    assert (r.status_code, r.json()) == (409, refused.json())
    assert w2.get("/summary").json()["day"] == 4
    expect(Caller(FEED, w2.http).post("/releases", {"package": "libz", "version": "1.0.1", "day": 4}, k=k), 409, "idempotency_key_reuse")


def httpx_client():
    import httpx
    return httpx.Client(base_url=BASE, timeout=5)
