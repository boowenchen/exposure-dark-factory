"""Stage-3 helpers on top of lib.py."""
from lib import *


def rq(pkg, i=None, f=None):
    return {"package": pkg, "range": {"introduced": i, "fixed": f}}


def rel(w, pkg, ver, day=0, eco=None, requires=..., **kw):
    body = {"package": pkg, "version": ver, "day": day, **eco_kw(eco)}
    if requires is not ...:
        body["requires"] = requires
    return w.feed.post("/releases", body, **kw)


def wide(n=3, crit=2):
    return default_reset([{"deployment_id": f"d{i}", "team_id": "t1", "criticality": crit,
                           "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(1, n + 1)])


def getdep(w, dep, **params):
    return w.ops.get(f"/deployments/{dep}", params=params or None)
