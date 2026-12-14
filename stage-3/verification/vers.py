"""Independent version oracle for Exposure stage 2 (written from stage-2 spec only).

parse(eco, text) -> key or None (None = not a version of that ecosystem / too long).
cmp(eco, a, b) -> -1/0/1 over texts.  Nothing here imports product code.
"""
from __future__ import annotations

import re

ECOS = ("plain", "wren", "heron", "crane")
_NUM = re.compile(r"(0|[1-9][0-9]{0,8})\Z")


def _num(s):
    return int(s) if _NUM.match(s) else None


def _plain(t):
    p = t.split(".")
    if len(p) != 3:
        return None
    n = [_num(x) for x in p]
    return None if None in n else tuple(n)


_IDENT = re.compile(r"[0-9A-Za-z-]+\Z")


def _wren(t):
    build = None
    if "+" in t:
        t, build = t.split("+", 1)
        ids = build.split(".")
        if not all(_IDENT.match(i) for i in ids):
            return None
    pre = None
    if "-" in t:
        t, pre = t.split("-", 1)
        ids = pre.split(".")
        out = []
        for i in ids:
            if not _IDENT.match(i):
                return None
            if i.isdigit():
                n = _num(i)
                if n is None:
                    return None
                out.append((0, n, ""))   # numeric
            else:
                out.append((1, 0, i))
        pre = out
    core = _plain(t)
    if core is None:
        return None
    return core, pre


def _wren_cmp(a, b):
    if a[0] != b[0]:
        return -1 if a[0] < b[0] else 1
    pa, pb = a[1], b[1]
    if pa is None and pb is None:
        return 0
    if pa is None:
        return 1
    if pb is None:
        return -1
    for x, y in zip(pa, pb):
        if x == y:
            continue
        if x[0] != y[0]:
            # a numeric identifier is NEWER than an alphanumeric one (spec)
            return 1 if x[0] == 0 else -1
        if x[0] == 0:
            return -1 if x[1] < y[1] else 1
        return -1 if x[2] < y[2] else 1
    return (len(pa) > len(pb)) - (len(pa) < len(pb))


_HSUF = re.compile(r"(?:(a|b|rc)|\.(post|dev))([0-9]+)\Z")


def _heron(t):
    epoch = 0
    if "!" in t:
        e, t = t.split("!", 1)
        epoch = _num(e)
        if epoch is None:
            return None
    m = re.search(r"(?:(a|b|rc)|\.(post|dev))([0-9]+)\Z", t)
    suf = None
    rel = t
    if m:
        kind = m.group(1) or m.group(2)
        n = _num(m.group(3))
        if n is None:
            return None
        suf = (kind, n)
        rel = t[:m.start()]
    parts = rel.split(".")
    if not 1 <= len(parts) <= 5:
        return None
    nums = [_num(x) for x in parts]
    if None in nums:
        return None
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()           # trailing zeros are irrelevant to the order
    return epoch, tuple(nums), suf


_HRANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}


def _heron_cmp(a, b):
    if a[0] != b[0]:
        return -1 if a[0] < b[0] else 1
    # shorter release followed by zeros; trailing zeros already stripped, so tuple compare
    # with implicit zero padding:
    ra, rb = list(a[1]), list(b[1])
    n = max(len(ra), len(rb))
    ra += [0] * (n - len(ra))
    rb += [0] * (n - len(rb))
    if ra != rb:
        return -1 if ra < rb else 1
    ka = (_HRANK[a[2][0] if a[2] else None], a[2][1] if a[2] else 0)
    kb = (_HRANK[b[2][0] if b[2] else None], b[2][1] if b[2] else 0)
    return (ka > kb) - (ka < kb)


_CPART = re.compile(r"[0-9A-Za-z.+~]+\Z")


def _cpart_ok(s):
    if not _CPART.match(s):
        return False
    return all(len(r) <= 9 for r in re.findall(r"[0-9]+", s))


def _crane(t):
    epoch = 0
    if ":" in t:
        e, t = t.split(":", 1)
        epoch = _num(e)
        if epoch is None:
            return None
    rev = "0"
    if "-" in t:
        t, rev = t.split("-", 1)
    if not t or not t[0].isdigit() or t[0] not in "0123456789":
        return None
    if not _cpart_ok(t) or not _cpart_ok(rev):
        return None
    return epoch, t, rev


def _ckey(ch):
    if ch == "~":
        return -1
    if ch == ".":
        return 1000
    if ch == "+":
        return 1001
    return 100 + ord(ch)       # letters, by their string order


def _runs(s):
    return re.findall(r"([^0-9]*)([0-9]*)", s)[:-1] if s else []


def _crane_part(a, b):
    ra = re.findall(r"([^0-9]*)([0-9]*)", a)
    rb = re.findall(r"([^0-9]*)([0-9]*)", b)
    # re.findall yields a trailing ('','') — drop empties at the end of both
    while ra and ra[-1] == ("", ""):
        ra.pop()
    while rb and rb[-1] == ("", ""):
        rb.pop()
    for i in range(max(len(ra), len(rb))):
        na, da = ra[i] if i < len(ra) else ("", "")
        nb, db = rb[i] if i < len(rb) else ("", "")
        ka = [_ckey(c) for c in na] + [0]
        kb = [_ckey(c) for c in nb] + [0]
        if ka != kb:
            return -1 if ka < kb else 1
        x, y = int(da or 0), int(db or 0)
        if x != y:
            return -1 if x < y else 1
    return 0


def _crane_cmp(a, b):
    if a[0] != b[0]:
        return -1 if a[0] < b[0] else 1
    c = _crane_part(a[1], b[1])
    return c or _crane_part(a[2], b[2])


_PARSE = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


def parse(eco, text):
    if not isinstance(text, str) or len(text) > 64 or text == "":
        return None
    return _PARSE[eco](text)


def _cmp_keys(eco, a, b):
    if eco == "plain":
        return (a > b) - (a < b)
    return {"wren": _wren_cmp, "heron": _heron_cmp, "crane": _crane_cmp}[eco](a, b)


def valid(eco, text):
    return parse(eco, text) is not None


def cmp(eco, a, b):
    ka, kb = parse(eco, a), parse(eco, b)
    assert ka is not None and kb is not None, (eco, a, b)
    return _cmp_keys(eco, ka, kb)


def inside(eco, v, ranges):
    return any((r["introduced"] is None or cmp(eco, v, r["introduced"]) >= 0) and
               (r["fixed"] is None or cmp(eco, v, r["fixed"]) < 0) for r in ranges)


def ranks(eco, texts):
    """equal versions share a rank"""
    ts = []
    for t in sorted(set(texts)):          # insertion sort by the ecosystem's order
        i = len(ts)
        while i > 0 and cmp(eco, ts[i - 1], t) > 0:
            i -= 1
        ts.insert(i, t)
    out, r = {}, -1
    prev = None
    for t in ts:
        if prev is None or cmp(eco, prev, t) != 0:
            r += 1
        out[t] = r
        prev = t
    return out


# ---- table-driven corpora for the tests --------------------------------------------------------
# (eco, text) that MUST be valid / invalid
VALID = {
    "plain": ["0.0.0", "1.2.3", "999999999.999999999.999999999", "10.0.0"],
    "wren": ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "0.0.0-0", "1.0.0-a-b", "1.0.0-0.3.7",
             "1.0.0-x.7.z.92", "1.0.0+001", "1.0.0-alpha+0.0", "1.0.0-01a", "1.0.0-999999999", "1.0.0-A.-",
             "1.0.0--", ],
    "heron": ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "1", "0", "1.2.3.4.5", "1.0a0", "1.0b12",
              "999999999!1", "2.0.0", "1!2.0.post0", "1.0.dev0", "0!1.0"],
    "crane": ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "1", "0", "1.0~", "1.0-0", "1.00", "1.000000000",
              "1.2-a", "1.2-~", "1.a", "1.2-1.2", "0:1", "1.2.a+b~c", "1a", "1.2-+", "1.2-.", "1.2-1~rc1"],
}
INVALID = {
    "plain": ["", "1", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "1.2.-3", "+1.2.3", "1.2.3 ", " 1.2.3",
              "1.2.3-rc1", "v1.2.3", "1.2.1000000000", "1000000000.0.0", "1..2", "1.2.", ".1.2", "1.2.3\n",
              "a.b.c", "1.2.3+b", "1.2.x", "1_0.2.3", "１.2.3"],
    "wren": ["1.4", "1.4.0-", "1.4.0+", "1.4.0-rc..1", "1.4.0-rc.", "1.4.0-.rc", "1.4.0+.", "1.4.0+a..b",
             "01.4.0", "1.4.0-01", "1.4.0-rc.01", "1.4.0-1000000000", "1.4.0-rc_1", "1.4.0+é", "1.4.0 ", "v1.4.0",
             "1.4.0-rc 1", "1.4.0.1", "1.4.0-00", "1.4.0-1.00", "1.4.0+a b", "-1.4.0", "1.4.0-rc.1.", "1.4.0++a"],
    "heron": ["", "1.", ".1", "1..2", "1.2.3.4.5.6", "!1", "1!", "01.0", "1.00", "1.0.a", "1.0rc", "1.0.post",
              "1.0.dev", "1.0a", "1.0rc01", "1.0.post01", "1.0.dev-1", "1.0c1", "1.0RC1", "1.0-rc1", "1.0+local",
              "1.0.rc1", "1.0.post1.dev1", "1.0rc1rc1", "1.0a1b1", "1!2!3", "1.0 ", "v1.0", "1.0post1",
              "1.0dev1", "1.0.0.0.0.0", "-1", "1.0.1000000000", "1000000000!1", "01!1", "1.0.alpha1", "1.0.post.1"],
    "crane": ["", "a1", ".1", "-1", ":1", "1:", "1:2:3", "01:1.0", "1.2-", "1.2-3-4", "1.2_3", "1.2 ", " 1.2",
              "1.2/3", "1.2000000000", "1.2-3000000000", "x:1.0", "1.0!", "1.2\n", "1:a", "1:-1", "1.2-é",
              "-:1", "1.2,3", "1000000000:1", "1.2-0123456789"],
}

# ordered chains: each list strictly ascending (a < b < c ...), per ecosystem.  Derived by hand from the spec.
CHAINS = {
    "plain": [["0.0.0", "0.0.1", "0.1.0", "1.0.0", "1.9.0", "1.10.0", "2.0.0", "999999999.0.0"]],
    "wren": [
        # numeric identifiers are NEWER than alphanumeric ones (spec rule 3); a shorter prefix is older
        ["1.0.0-a", "1.0.0-a.1", "1.0.0-a.1.1", "1.0.0-b", "1.0.0-0", "1.0.0-1", "1.0.0-2", "1.0.0-10", "1.0.0"],
        ["1.0.0-alpha", "1.0.0-alpha.beta", "1.0.0-alpha.1", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11",
         "1.0.0-rc.1", "1.0.0"],
        ["1.0.0--", "1.0.0-0a", "1.0.0-A", "1.0.0-a"],     # '-' < digit < upper < lower, character by character
        ["1.0.0-x", "1.0.0-x.0"],
        ["1.0.0-rc.1", "1.0.0", "1.0.1-0", "1.0.1", "1.1.0-0", "1.1.0", "2.0.0-0"],
        ["1.0.0-2", "1.0.0-10"],                           # numeric identifiers compare as numbers
        ["1.0.0-9", "1.0.0-9.0", "1.0.0-9.0.0"],
        ["1.0.0-rc.1", "1.0.0-rc.1.a"] ,
    ],
    "heron": [
        ["1.0.dev0", "1.0.dev1", "1.0a0", "1.0a1", "1.0b0", "1.0rc0", "1.0rc1", "1.0", "1.0.post0", "1.0.post1",
         "1.0.1.dev0", "1.0.1"],
        ["1.0", "1.0.0.1", "1.0.1", "1.1", "1.10", "2", "10"],
        ["2.0", "1!0.1"],
        ["1!0.1", "2!0.0"],
        ["1.0.post9", "1.0.1.dev0"],
        ["1.0a9", "1.0b0"],
        ["1.0.0.0.1", "1.0.0.1"],
        ["0.9.9.9.9", "1"],
        ["1.0.dev9", "1.0a0"],
        ["1.0rc9", "1.0"],
        ["1.0.post0", "1.1.dev0"],
    ],
    "crane": [
        # '~' < end of run < letters < '.' < '+'
        ["1.0~", "1.0~rc1", "1.0~rc2", "1.0", "1.0a", "1.0.0", "1.0.1", "1.0+", "1.1"],
        ["1.0a", "1.0b", "1.0z", "1.0.", "1.0+"],
        ["1.0A", "1.0Z", "1.0a", "1.0z"],                  # letters compare as strings
        ["1.9", "1.10"],
        ["1.2-1", "1.2-2", "1.2-10"],
        ["1.2", "1.2-1"],                                  # no revision == revision 0
        ["1.2~", "1.2"],
        ["1.9-9", "1:0.1", "2:0.0"],                       # epoch dominates
        ["1.2-~", "1.2-0", "1.2-a"],
        ["1.2-1~", "1.2-1"],
        ["1a1", "1a2", "1a10", "1b"],
        ["1", "1.0"],
        ["1.2.3", "1.2.3a"],
        ["1.0", "1.0.0"],
        ["1.0~~", "1.0~", "1.0"],
    ],
}

# groups of texts that are "the same version" (all valid for the ecosystem)
SAME = {
    "plain": [],
    "wren": [["1.0.0", "1.0.0+a", "1.0.0+b.1", "1.0.0+001"], ["1.0.0-rc.1", "1.0.0-rc.1+x"]],
    "heron": [["2.0", "2.0.0", "2.0.0.0", "2.0.0.0.0", "0!2.0"], ["1.0rc1", "1.0.0rc1"], ["1", "1.0", "1.0.0"],
              ["1.0.post0", "1.0.0.post0"], ["1.0.dev3", "1.0.0.dev3"]],
    "crane": [["1.2", "1.2-0", "1.2-00", "0:1.2", "0:1.2-0", "1.2-000"],
              ["1.002", "1.2", "1.02"], ["1.2-1", "1.2-01", "1.2-001"], ["1a1", "1a01", "1a001"],
              ["1.0", "1.00", "1.000"], ["1.0.", "1.0.0", "1.0.00"]],
}
