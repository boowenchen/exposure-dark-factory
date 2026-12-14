"""Independent reference model of the Exposure spec (written from spec.md only)."""
from __future__ import annotations


def vt(v):
    a, b, c = v.split(".")
    return (int(a), int(b), int(c))


def inside(v, ranges):
    x = vt(v)
    return any((r["introduced"] is None or x >= vt(r["introduced"])) and
               (r["fixed"] is None or x < vt(r["fixed"])) for r in ranges)


def fix_days(sev):
    return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180


class Model:
    def __init__(self, body):
        self.deps = {d["deployment_id"]: {"deployment_id": d["deployment_id"], "team_id": d["team_id"],
                                          "criticality": d["criticality"], "windows": sorted(d["windows"]),
                                          "packages": {}, "last_scan_day": None} for d in body["deployments"]}
        self.highest = 0
        self.releases = {}          # pkg -> set(version)
        self.advs = {}
        self.expo = {}              # (dep, adv) -> {opened_day, fix_by, version}
        self.plans = set()

    # -- helpers
    def _refresh(self, dep, adv_ids, day):
        d = self.deps[dep]
        for aid in adv_ids:
            a = self.advs[aid]
            v = d["packages"].get(a["package"])
            holds = v is not None and inside(v, a["ranges"])
            k = (dep, aid)
            if holds and k not in self.expo:
                self.expo[k] = {"opened_day": day, "fix_by": day + fix_days(a["severity"]), "version": v}
            elif holds:
                self.expo[k]["version"] = v
            elif k in self.expo:
                del self.expo[k]

    def _bump(self, day):
        self.highest = max(self.highest, day)

    def stale(self, day):
        return day < self.highest

    # -- operations: return expected status/code (None code = success)
    def release(self, pkg, ver, day):
        if self.stale(day):
            return 409, "stale_time"
        if ver in self.releases.get(pkg, ()):
            return 409, "already_released"
        self.releases.setdefault(pkg, set()).add(ver)
        self._bump(day)
        return 201, None

    def advise(self, aid, pkg, ranges, sev, lik, day):
        if self.stale(day):
            return 409, "stale_time"
        if aid in self.advs:
            return 409, "already_exists"
        self.advs[aid] = {"advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev,
                          "likelihood": lik, "published_day": day, "exploited_day": None}
        for dep in self.deps:
            self._refresh(dep, [aid], day)
        self._bump(day)
        return 201, None

    def flag(self, aid, day):
        if aid not in self.advs:
            return 404, "not_found"
        if self.stale(day):
            return 409, "stale_time"
        if self.advs[aid]["exploited_day"] is not None:
            return 409, "already_exploited"
        self.advs[aid]["exploited_day"] = day
        self._bump(day)
        return 200, None

    def scan(self, dep, pkgs, day):
        if self.stale(day):
            return 409, "stale_time"
        for p in pkgs:
            if p["version"] not in self.releases.get(p["package"], ()):
                return 409, "unknown_release"
        d = self.deps[dep]
        d["packages"] = {p["package"]: p["version"] for p in pkgs}
        d["last_scan_day"] = day
        self._refresh(dep, list(self.advs), day)
        self._bump(day)
        return 200, None

    def change(self, dep, day, criticality=None, windows=None):
        if self.stale(day):
            return 409, "stale_time"
        d = self.deps[dep]
        if criticality is not None:
            d["criticality"] = criticality
        if windows is not None:
            d["windows"] = sorted(windows)
        self._bump(day)
        return 200, None

    def plan_state(self, day, slots):
        if self.stale(day):
            return 409, "stale_time"
        if day in self.plans:
            return 409, "already_planned"
        return 201, None

    def commit_plan(self, day):
        self.plans.add(day)
        self._bump(day)

    # -- views
    def deployment(self, dep):
        d = self.deps[dep]
        return {"deployment_id": dep, "team_id": d["team_id"], "criticality": d["criticality"],
                "windows": d["windows"], "last_scan_day": d["last_scan_day"],
                "packages": [{"package": p, "version": v} for p, v in sorted(d["packages"].items())]}

    def exposure_rows(self, day=None):
        day = self.highest if day is None else day
        out = []
        for (dep, aid) in sorted(self.expo):
            e, a = self.expo[(dep, aid)], self.advs[aid]
            out.append({"deployment_id": dep, "advisory_id": aid, "package": a["package"],
                        "version": e["version"], "opened_day": e["opened_day"], "fix_by": e["fix_by"],
                        "exploited": a["exploited_day"] is not None, "overdue": day > e["fix_by"]})
        return out

    def weight(self, dep, aid, day):
        e, a = self.expo[(dep, aid)], self.advs[aid]
        w = self.deps[dep]["criticality"] * a["severity"]
        if a["exploited_day"] is not None and a["exploited_day"] <= day:
            w *= 10
        if day > e["fix_by"]:
            w *= 5
        return w

    def summary(self):
        d = self.highest
        rows = self.exposure_rows()
        return {"day": d, "open_exposures": len(rows), "overdue": sum(r["overdue"] for r in rows),
                "exploited_open": sum(r["exploited"] for r in rows),
                "risk": sum(self.weight(r["deployment_id"], r["advisory_id"], d) for r in rows)}

    # -- plan legality (rules 3 and 4 of section 1)
    def candidates(self, day, taken):
        """(dep, pkg) -> sorted legal upgrade versions that close at least one open exposure."""
        out = {}
        for dep, d in self.deps.items():
            if day % 7 not in d["windows"]:
                continue
            for pkg, cur in d["packages"].items():
                if (dep, pkg) in taken:
                    continue
                opens = [self.advs[a]["ranges"] for (dd, a) in self.expo
                         if dd == dep and self.advs[a]["package"] == pkg]
                vs = [v for v in self.releases.get(pkg, ()) if vt(v) > vt(cur)
                      and any(not inside(v, rg) for rg in opens)]
                if vs:
                    out[(dep, pkg)] = [x for _, x in sorted((vt(y), y) for y in vs)]
        return out

    def check_plan(self, day, slots, ups):
        """Return a list of rule violations (empty = legal)."""
        bad, seen = [], set()
        if len(ups) > slots:
            bad.append(f"{len(ups)} upgrades > {slots} slots")
        for u in ups:
            dep, pkg, ver = u["deployment_id"], u["package"], u["version"]
            d = self.deps.get(dep)
            if d is None:
                bad.append(f"unknown deployment {dep}"); continue
            if day % 7 not in d["windows"]:
                bad.append(f"{dep} not in window on day {day}")
            if pkg not in d["packages"]:
                bad.append(f"{dep} does not run {pkg}"); continue
            if ver not in self.releases.get(pkg, ()):
                bad.append(f"{pkg} {ver} not released")
            elif vt(ver) <= vt(d["packages"][pkg]):
                bad.append(f"{dep}/{pkg} {ver} not newer than {d['packages'][pkg]}")
            if (dep, pkg) in seen:
                bad.append(f"duplicate {dep}/{pkg}")
            seen.add((dep, pkg))
        if len(ups) < slots and not bad:
            more = self.candidates(day, seen)
            if more:
                bad.append(f"rule 4: {len(ups)}<{slots} but legal closing upgrade left, e.g. {next(iter(more))}")
        return bad
