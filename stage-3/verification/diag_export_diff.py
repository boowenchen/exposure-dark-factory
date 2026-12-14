import sys, subprocess, time, json, os
sys.path.insert(0, '.')
import httpx
from lib3 import *
import test_volume3 as tv
from test_volume2 import big
rng, body = big(23)
http = httpx.Client(base_url=BASE, timeout=120)
pk = tv.load3(http, rng, body, nver=8)
tv.history(http, rng, body, pk, 8, days=int(os.environ.get("D", "6")), slots=20)
a = http.get("/_test/export").json()
subprocess.run(os.environ["EXPOSURE_RESTART_CMD"], shell=True, check=True)
for _ in range(100):
    try:
        if httpx.get(BASE + "/health", timeout=2).status_code == 200: break
    except Exception: time.sleep(.2)
b = http.get("/_test/export").json()
def diff(x, y, path=""):
    if type(x) != type(y): print(path, "type", type(x), type(y)); return
    if isinstance(x, dict):
        for k in set(x) | set(y):
            if k not in x or k not in y: print(path + "/" + k, "missing in", "before" if k not in x else "after")
            else: diff(x[k], y[k], path + "/" + k)
    elif isinstance(x, list):
        if len(x) != len(y): print(path, "len", len(x), len(y)); 
        for i, (p, q) in enumerate(zip(x, y)):
            if p != q:
                diff(p, q, f"{path}[{i}]"); 
                if i > 3: break
    elif x != y: print(path, repr(x)[:80], repr(y)[:80])
diff(a, b)
print("top keys", list(a))
