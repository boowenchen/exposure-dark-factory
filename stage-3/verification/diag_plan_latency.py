import sys, time, json
sys.path.insert(0, '.')
import httpx
from lib3 import *
import test_volume3 as tv
from test_volume2 import big
rng, body = big(21)
http = httpx.Client(base_url=BASE, timeout=60.0)
pk = tv.load3(http, rng, body)
ops = Caller(OPS, http)
res=[]
for day in range(1, 25):
    t=time.monotonic(); r=ops.post("/plans", {"day": day, "slots": 40}); d=time.monotonic()-t
    res.append((day, round(d,2), len(r.json()["plan"]["upgrades"])))
    print(day, round(d,2), len(r.json()["plan"]["upgrades"]), flush=True)
