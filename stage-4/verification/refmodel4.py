"""Independent reference model of the Exposure stage-4 moment model (plain ecosystem, no `requires`), written from
the stage-4 spec text only.  It keeps the log of accepted requests and recomputes any view by replaying it.

Readings (all from the spec text):
* moments are ordered by (day, acceptance order); a deployment runs what its last scan up to the moment reported;
* an advisory covers, at a moment, the ranges/severity of its last amendment up to it, and nothing before its
  publication or from its withdrawal on; an exposure is a maximal run of moments at which rule 2 holds; its
  opened_day is the day of its first moment;
* fix_by = opened_day + §9 days for the advisory's severity on the day read (last amendment with day <= read day);
* `known=k`: only the requests accepted before the first accepted request with day > k exist;
* exploited: the advisory's exploited_day (since, else the flag day) <= day read; a flag is part of the view when
  it is part of the replayed log, whatever its day;
* accepted on a day: some acceptance (same deployment+advisory, any exposure of that pair) has from <= day <= until;
  accepted_until = highest until among those covering the day; accepted => overdue false, weight 0.
"""
from __future__ import annotations

DAYS = ((90, 7), (70, 30), (40, 90), (0, 180))


def v(t):
    return tuple(int(x) for x in t.split("."))


def inside(ver, ranges):
    x = v(ver)
    for r in ranges:
        if (r["introduced"] is None or x >= v(r["introduced"])) and (r["fixed"] is None or x < v(r["fixed"])):
            return True
    return False


def fix_days(sev):
    for lo, d in DAYS:
        if sev >= lo:
            return d
    raise ValueError(sev)


class Model:
    def __init__(self, body):
        self.deps = {d["deployment_id"]: dict(d) for d in body["deployments"]}
        self.team_of = {d["deployment_id"]: d["team_id"] for d in body["deployments"]}
        self.base = {d["deployment_id"]: {"criticality": d["criticality"], "windows": sorted(d["windows"])}
                     for d in body["deployments"]}
        self.log = []               # accepted mutating requests, in order
        self.highest = 0
        self.released = set()       # (pkg, ver)
        self.advs = {}              # aid -> {"pkg", "published", "withdrawn_day", "flagged"}
        self.floor = None

    # ---------------------------------------------------------------- requests
    def _acc(self, e):
        e["seq"] = len(self.log)
        self.log.append(e)
        self.highest = max(self.highest, e["day"]) if e["kind"] != "scan" else max(self.highest, e["day"])
        return e

    def stale(self, day, scan=False):
        return day < self.highest - (14 if scan else 0)

    def release(self, pkg, ver, day):
        if self.stale(day):
            return 409, "stale_time"
        if (pkg, ver) in self.released:
            return 409, "already_released"
        self.released.add((pkg, ver))
        self._acc({"kind": "release", "day": day})
        return 201, None

    def advise(self, aid, pkg, ranges, sev, day):
        if self.stale(day):
            return 409, "stale_time"
        if aid in self.advs:
            return 409, "already_exists"
        self.advs[aid] = {"pkg": pkg, "published": day, "withdrawn_day": None, "flagged": False}
        self._acc({"kind": "advisory", "day": day, "aid": aid, "pkg": pkg, "ranges": ranges, "sev": sev})
        return 201, None

    def amend(self, aid, day, ranges, sev):
        if self.stale(day):
            return 409, "stale_time"
        if self.advs[aid]["withdrawn_day"] is not None:
            return 409, "withdrawn"
        self._acc({"kind": "amend", "day": day, "aid": aid, "ranges": ranges, "sev": sev})
        return 200, None

    def withdraw(self, aid, day):
        if self.stale(day):
            return 409, "stale_time"
        if self.advs[aid]["withdrawn_day"] is not None:
            return 409, "withdrawn"
        self.advs[aid]["withdrawn_day"] = day
        self._acc({"kind": "withdraw", "day": day, "aid": aid})
        return 200, None

    def flag(self, aid, day, since=None):
        if self.stale(day):
            return 409, "stale_time"
        a = self.advs[aid]
        if a["withdrawn_day"] is not None:
            return 409, "withdrawn"
        if a["flagged"]:
            return 409, "already_exploited"
        if since is not None and since < a["published"]:
            return 409, "before_publication"
        a["flagged"] = True
        self._acc({"kind": "flag", "day": day, "aid": aid, "exploited_day": day if since is None else since})
        return 200, None

    def scan(self, dep, pkgs, day):
        if self.stale(day, scan=True):
            return 409, "stale_time"
        if any((p, t) not in self.released for p, t in pkgs.items()):
            return 409, "unknown_release"
        self._acc({"kind": "scan", "day": day, "dep": dep, "pkgs": dict(pkgs)})
        return 200, None

    def change(self, dep, day, crit=None, windows=None):
        if self.stale(day):
            return 409, "stale_time"
        self._acc({"kind": "change", "day": day, "dep": dep, "crit": crit,
                   "windows": sorted(windows) if windows is not None else None})
        return 200, None

    def accept(self, dep, aid, until, day):
        if self.stale(day):
            return 409, "stale_time"
        if (dep, aid) not in self.holding_now():
            return 409, "not_exposed"
        self._acc({"kind": "accept", "day": day, "dep": dep, "aid": aid, "until": until})
        return 201, None

    # ---------------------------------------------------------------- replay
    def replay(self, as_of=None, known=None):
        """returns the state at the end of day `as_of` (default: highest) as the service knew it at end of `known`"""
        log = self.log
        if known is not None:
            cut = next((i for i, e in enumerate(log) if e["day"] > known), len(log))
            log = log[:cut]
        D = self.highest if as_of is None else as_of
        flags = {e["aid"]: e["exploited_day"] for e in log if e["kind"] == "flag"}
        moments = [t[2] for t in sorted((e["day"], e["seq"], e) for e in log
                                        if e["day"] <= D and e["kind"] not in ("flag", "accept"))]
        accepts = [e for e in log if e["kind"] == "accept"]
        run = {d: {} for d in self.deps}                    # dep -> {pkg: ver}
        last_scan = {d: None for d in self.deps}            # dep -> (day, seq, pkgs)
        crit = {d: self.base[d]["criticality"] for d in self.deps}
        wins = {d: list(self.base[d]["windows"]) for d in self.deps}
        adv = {}                                           # aid -> {"pkg","ranges","sev","on"}
        opened = {}                                        # (dep, aid) -> opened_day
        for e in moments:
            k = e["kind"]
            if k == "scan":
                run[e["dep"]] = dict(e["pkgs"])
                last_scan[e["dep"]] = (e["day"], e["seq"], dict(e["pkgs"]))
            elif k == "advisory":
                adv[e["aid"]] = {"pkg": e["pkg"], "ranges": e["ranges"], "sev": e["sev"], "on": True}
            elif k == "amend":
                a = adv[e["aid"]]
                if e["ranges"] is not None:
                    a["ranges"] = e["ranges"]
                if e["sev"] is not None:
                    a["sev"] = e["sev"]
            elif k == "withdraw":
                adv[e["aid"]]["on"] = False
            elif k == "change":
                if e["crit"] is not None:
                    crit[e["dep"]] = e["crit"]
                if e["windows"] is not None:
                    wins[e["dep"]] = e["windows"]
            # recompute which pairs hold after this moment
            holding = set()
            for dep, pk in run.items():
                for aid, a in adv.items():
                    if a["on"] and a["pkg"] in pk and inside(pk[a["pkg"]], a["ranges"]):
                        holding.add((dep, aid))
            for pair in list(opened):
                if pair not in holding:
                    del opened[pair]
            for pair in holding:
                opened.setdefault(pair, e["day"])
        return {"D": D, "run": run, "last_scan": last_scan, "crit": crit, "wins": wins, "adv": adv, "opened": opened,
                "flags": flags, "accepts": accepts}

    def holding_now(self):
        return set(self.replay()["opened"])

    def until(self, st, dep, aid):
        D = st["D"]
        ups = [a["until"] for a in st["accepts"] if a["dep"] == dep and a["aid"] == aid and a["day"] <= D <= a["until"]]
        return max(ups) if ups else None

    def rows(self, as_of=None, known=None):
        st = self.replay(as_of, known)
        D = st["D"]
        out = []
        for (dep, aid) in sorted(st["opened"]):
            a = st["adv"][aid]
            fb = st["opened"][(dep, aid)] + fix_days(a["sev"])
            acc = self.until(st, dep, aid)
            ex = st["flags"].get(aid)
            out.append({"deployment_id": dep, "advisory_id": aid, "ecosystem": "plain", "package": a["pkg"],
                        "version": st["run"][dep][a["pkg"]], "via": [a["pkg"]],
                        "opened_day": st["opened"][(dep, aid)], "fix_by": fb,
                        "exploited": ex is not None and ex <= D,
                        "overdue": D > fb and acc is None, "accepted_until": acc,
                        "_crit": st["crit"][dep], "_sev": a["sev"]})
        return out

    def summary(self, as_of=None, known=None):
        rows = self.rows(as_of, known)
        D = self.highest if as_of is None else as_of
        risk = 0
        for r in rows:
            if r["accepted_until"] is not None:
                continue
            w = r["_crit"] * r["_sev"]
            if r["exploited"]:
                w *= 10
            if D > r["fix_by"]:
                w *= 5
            risk += w
        return {"day": D, "open_exposures": len(rows), "overdue": sum(r["overdue"] for r in rows),
                "exploited_open": sum(r["exploited"] for r in rows), "risk": risk}

    def public_rows(self, as_of=None, known=None):
        return [{k: x for k, x in r.items() if not k.startswith("_")} for r in self.rows(as_of, known)]

    def deployment(self, dep, as_of=None):
        st = self.replay(as_of)
        ls = st["last_scan"][dep]
        pk = ls[2] if ls else {}
        return {"deployment_id": dep, "team_id": self.team_of[dep], "criticality": st["crit"][dep],
                "windows": st["wins"][dep],
                "packages": [{"ecosystem": "plain", "package": p, "version": t} for p, t in sorted(pk.items())],
                "last_scan_day": ls[0] if ls else None}
