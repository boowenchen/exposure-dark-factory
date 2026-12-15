import os, sys, json, time
sys.path.insert(0, "/srv/df/workspace/seats/verifier/stage-4/verification")
os.environ["LAT_SOFT"] = "1"
import httpx
from lib3 import *
from test_volume2 import big, pct, LAT, VIOL
from test_volume3 import load3, rss_mb
import test_volume4 as t
rng, body = big(32)
http = httpx.Client(base_url=BASE, timeout=30)
t0 = time.time()
pk = load3(http, rng, body, nver=12)
print("load s", round(time.time() - t0, 1), "rss", rss_mb())
t0 = time.time()
t.history4(http, rng, body, pk, 12, days=30, slots=20)
print("history4 30d s", round(time.time() - t0, 1), "rss", rss_mb())
out = {l: pct(l) for l in sorted({l for l, _ in LAT})}
print(json.dumps({k: v for k, v in out.items() if k in ("plan", "scan", "scan-late", "amendment", "acceptance", "withdrawal", "flag", "exposures-page", "release", "advisory")}))
print("violations", VIOL[:10], len(VIOL))
ops = Caller(OPS, http)
for p in ({}, {"as_of": 10}, {"as_of": 10, "known": 20}, {"as_of": 5, "known": 30}):
    s = time.time(); ops.get("/summary", params=p); a = time.time() - s
    s = time.time(); ops.get("/exposures", params={**p, "limit": 100}); b = time.time() - s
    print(p, "summary", round(a, 3), "exposures", round(b, 3))
print("rss", rss_mb())
