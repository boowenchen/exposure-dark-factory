import sys; sys.path.insert(0,'.')
from lib3 import *
w=World()
expect(w.release("libz","1.0.0",0),201); expect(w.release("libz","1.1.0",0),201)
expect(w.advise("A1",ranges=[{"introduced":None,"fixed":"1.1.0"}],sev=80,day=1),201)
expect(w.scan("d1",{"libz":"1.0.0"},day=2),200)
expect(w.scan("d1",{"libz":"1.1.0"},day=5),200)
ops=w.ops
before=[ops.get("/summary",params={"as_of":a}).json() for a in range(6)]
doc=w.http.get("/_test/export").json()
print(w.http.post("/_test/import",json=doc).status_code)
for a in range(6):
    r=ops.get("/summary",params={"as_of":a}); print(a,r.status_code,r.json()==before[a])
