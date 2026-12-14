"""Stage-4 helpers on top of lib.py / lib3.py (written from the stage-4 spec only)."""
from lib3 import *

LIBZ_RANGE = [{"introduced": "1.0.0", "fixed": "1.2.0"}]


def amend(w, aid, day=0, ranges=..., sev=..., **kw):
    body = {"day": day}
    if ranges is not ...:
        body["ranges"] = ranges
    if sev is not ...:
        body["severity"] = sev
    return w.feed.post(f"/advisories/{aid}/amendments", body, **kw)


def withdraw(w, aid, day=0, **kw):
    return w.feed.post(f"/advisories/{aid}/withdrawal", {"day": day}, **kw)


def flag_since(w, aid, day, since, **kw):
    return w.feed.post(f"/advisories/{aid}/exploited", {"day": day, "since": since}, **kw)


def accept(w, dep, aid, until, day=0, caller=None, **kw):
    return (caller or w.ops).post("/acceptances", {"deployment_id": dep, "advisory_id": aid,
                                                    "until": until, "day": day}, **kw)


def advisory(w, aid):
    r = w.ops.get(f"/advisories/{aid}")
    expect(r, 200)
    return r.json()["advisory"]


def expo(w, caller=None, **params):
    r = (caller or w.ops).get("/exposures", params=params or None)
    expect(r, 200)
    return r.json()["exposures"]


def keyed(rows):
    return {(r["deployment_id"], r["advisory_id"]): r for r in rows}


def summ(w, **params):
    r = w.ops.get("/summary", params=params or None)
    expect(r, 200)
    return r.json()


def basic(n_versions=("1.0.0", "1.1.0", "1.2.0", "1.3.0"), pkg="libz"):
    """a World with libz releases at day 0"""
    w = World()
    for v in n_versions:
        expect(w.release(pkg, v, 0), 201)
    return w
