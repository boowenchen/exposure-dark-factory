"""Grow the live WAL to just under the compaction trigger at the current state, then exit (caller kill -9s and restarts).
usage: worst_tail.py <base_url> <wal_path> [target_bytes]   (writes valid late-free scans at the highest accepted day)"""
import os
import random
import sys
import httpx
from lib3 import *
from test_volume2 import big, vtext

url, wal = sys.argv[1], sys.argv[2]
lo_t, hi_t = (int(sys.argv[3]) if len(sys.argv) > 3 else 2_900_000), 3_100_000   # 3 MiB = 3,145,728
rng, body = big(33)
http = httpx.Client(base_url=url, timeout=30)
scan, ops = Caller(SCAN, http), Caller(OPS, http)
hi = ops.get("/summary").json()["day"]
deps = [d["deployment_id"] for d in body["deployments"]]
pk = [(ECOS[i % 4], f"pkg-{i:02d}") for i in range(100)]
n = 0
while True:
    sz = os.path.getsize(wal)
    if lo_t <= sz <= hi_t:
        break
    dep = deps[n % len(deps)]
    run = [{"ecosystem": e, "package": p, "version": vtext(e, rng.randrange(20))} for e, p in rng.sample(pk, 30)]
    r = scan.post(f"/deployments/{dep}/scans", {"day": hi, "packages": run})
    assert r.status_code == 200, r.text
    n += 1
print(f"tail bytes={os.path.getsize(wal)} extra_scans={n}")
