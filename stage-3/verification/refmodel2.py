"""Independent reference model of Exposure stage 2 (ecosystems, yanks, freezes, slots)."""
from __future__ import annotations

import vers


def fix_days(sev):
    return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180


class Model:
    def __init__(self, body):
        self.deps = {d["deployment_id"]: {"team_id": d["team_id"], "criticality": d["criticality"],
                                          "windows": sorted(d["windows"]), "packages": {}, "last_scan_day": None,
                                          "freezes": []} for d in body["deployments"]}
        self.highest = 0
        self.releases = {}      # (eco,pkg) -> [texts]
        self.yanked = set()     # (eco,pkg,text) of the release as released
        self.advs = {}
        self.expo = {}
        self.plans = set()

    # ---- version helpers
    def find(self, eco, pkg, text):
        """the release text equal (by order) to `text`, or None"""
        for t in self.releases.get((eco, pkg), ()):
            if vers.cmp(eco, t, text) == 0:
                return t
        return None

    def stale(self, day):
        return day < self.highest

    def _bump(self, day):
        self.highest = max(self.highest, day)

    def _refresh(self, dep, aids, day):
        d = self.deps[dep]
        for aid in aids:
            a = self.advs[aid]
            v = d["packages"].get((a["ecosystem"], a["package"]))
            holds = v is not None and vers.inside(a["ecosystem"], v, a["ranges"])
            k = (dep, aid)
            if holds and k not in self.expo:
                self.expo[k] = {"opened_day": day, "fix_by": day + fix_days(a["severity"]), "version": v}
            elif holds:
                self.expo[k]["version"] = v
            elif k in self.expo:
                del self.expo[k]

    # ---- operations (return (status, code))
    def release(self, eco, pkg, ver, day):
        if self.stale(day):
            return 409, "stale_time"
        if self.find(eco, pkg, ver) is not None:
            return 409, "already_released"
        self.releases.setdefault((eco, pkg), []).append(ver)
        self._bump(day)
        return 201, None

    def advise(self, aid, eco, pkg, ranges, sev, lik, day):
        if self.stale(day):
            return 409, "stale_time"
        if aid in self.advs:
            return 409, "already_exists"
        self.advs[aid] = {"advisory_id": aid, "ecosystem": eco, "package": pkg, "ranges": ranges, "severity": sev,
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
        """pkgs: [(eco, pkg, text)]"""
        if self.stale(day):
            return 409, "stale_time"
        for eco, pkg, t in pkgs:
            if self.find(eco, pkg, t) is None:
                return 409, "unknown_release"
        d = self.deps[dep]
        d["packages"] = {(e, p): t for e, p, t in pkgs}
        d["last_scan_day"] = day
        self._refresh(dep, list(self.advs), day)
        self._bump(day)
        return 200, None

    def yank(self, eco, pkg, ver, day):
        if self.stale(day):
            return 409, "stale_time"
        t = self.find(eco, pkg, ver)
        if t is None:
            return 409, "unknown_release"
        if (eco, pkg, t) in self.yanked:
            return 409, "already_yanked"
        self.yanked.add((eco, pkg, t))
        self._bump(day)
        return 200, None

    def freeze(self, dep, frm, until, day):
        if self.stale(day):
            return 409, "stale_time"
        self.deps[dep]["freezes"].append((frm, until))
        self._bump(day)
        return 201, None

    def plan_state(self, day):
        if self.stale(day):
            return 409, "stale_time"
        if day in self.plans:
            return 409, "already_planned"
        return 201, None

    def commit_plan(self, day):
        self.plans.add(day)
        self._bump(day)

    # ---- views
    def frozen(self, dep, day):
        return any(a <= day <= b for a, b in self.deps[dep]["freezes"])

    def rows(self):
        out = []
        for (dep, aid) in sorted(self.expo):
            e, a = self.expo[(dep, aid)], self.advs[aid]
            out.append({"deployment_id": dep, "advisory_id": aid, "ecosystem": a["ecosystem"], "package": a["package"],
                        "version": e["version"], "via": [a["package"]], "opened_day": e["opened_day"], "fix_by": e["fix_by"],
                        "exploited": a["exploited_day"] is not None, "overdue": self.highest > e["fix_by"]})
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
        rows = self.rows()
        return {"day": d, "open_exposures": len(rows), "overdue": sum(r["overdue"] for r in rows),
                "exploited_open": sum(r["exploited"] for r in rows),
                "risk": sum(self.weight(r["deployment_id"], r["advisory_id"], d) for r in rows)}

    def deployment_view(self, dep):
        d = self.deps[dep]
        return [{"ecosystem": e, "package": p, "version": t} for (e, p), t in sorted(d["packages"].items())]

    # ---- feasibility: rules 3 and 4 with slot sharing
    def targets(self, dep, eco, pkg):
        """released, not yanked versions newer than what dep runs"""
        cur = self.deps[dep]["packages"][(eco, pkg)]
        return [t for t in self.releases.get((eco, pkg), ()) if (eco, pkg, t) not in self.yanked
                and vers.cmp(eco, t, cur) > 0]

    def closes(self, dep, eco, pkg, t):
        return any(vers.inside(eco, self.deps[dep]["packages"][(eco, pkg)], a["ranges"])
                   and not vers.inside(eco, t, a["ranges"])
                   for (dd, aid) in self.expo for a in [self.advs[aid]]
                   if dd == dep and a["ecosystem"] == eco and a["package"] == pkg)

    @staticmethod
    def slot_ids(ups):
        """plain: one slot each; others: one per (eco, pkg, version-by-order)"""
        seen, n = [], 0
        for i, u in enumerate(ups):
            if u["ecosystem"] == "plain":
                n += 1
                continue
            if not any(s[0] == u["ecosystem"] and s[1] == u["package"] and vers.cmp(u["ecosystem"], s[2], u["version"]) == 0
                       for s in seen):
                seen.append((u["ecosystem"], u["package"], u["version"]))
        return n + len(seen)

    def check_plan(self, day, slots, ups, rule4=True):
        bad, taken = [], set()
        for u in ups:
            dep, eco, pkg, ver = u["deployment_id"], u.get("ecosystem"), u["package"], u["version"]
            if eco not in vers.ECOS:
                bad.append(f"upgrade lacks a valid ecosystem: {u}")
                continue
            d = self.deps.get(dep)
            if d is None:
                bad.append(f"unknown deployment {dep}")
                continue
            if day % 7 not in d["windows"]:
                bad.append(f"{dep} not in window on day {day}")
            if self.frozen(dep, day):
                bad.append(f"{dep} frozen on day {day}")
            if (eco, pkg) not in d["packages"]:
                bad.append(f"{dep} does not run {eco} {pkg}")
                continue
            if not vers.valid(eco, ver):
                bad.append(f"invalid version text {ver!r}")
                continue
            rel = self.find(eco, pkg, ver)
            if rel is None:
                bad.append(f"{eco} {pkg} {ver} not released")
            else:
                if (eco, pkg, rel) in self.yanked:
                    bad.append(f"{eco} {pkg} {ver} is yanked")
                if vers.cmp(eco, ver, d["packages"][(eco, pkg)]) <= 0:
                    bad.append(f"{dep}/{pkg} {ver} not newer than {d['packages'][(eco, pkg)]}")
            if (dep, eco, pkg) in taken:
                bad.append(f"duplicate {dep}/{eco}/{pkg}")
            taken.add((dep, eco, pkg))
        if bad:
            return bad
        used = self.slot_ids(ups)
        if used > slots:
            return [f"{used} slots > {slots}"]
        if rule4 and used < slots:
            for dep, d in self.deps.items():
                if day % 7 not in d["windows"] or self.frozen(dep, day):
                    continue
                for (eco, pkg) in d["packages"]:
                    if (dep, eco, pkg) in taken:
                        continue
                    for t in self.targets(dep, eco, pkg):
                        if self.closes(dep, eco, pkg, t):
                            return [f"rule 4: {used}<{slots} slots but {dep} {eco} {pkg} -> {t} would close an exposure"]
        return []

    def baseline_plan(self, day, slots):
        """the updated section-14 policy, implemented independently from the spec text"""
        cand = []
        for (dep, aid) in self.expo:
            d = self.deps[dep]
            a = self.advs[aid]
            if day % 7 not in d["windows"] or self.frozen(dep, day):
                continue
            eco, pkg = a["ecosystem"], a["package"]
            if not self.targets_closing(dep, aid):
                continue
            cand.append((-self.weight(dep, aid, day), dep, aid))
        cand.sort()
        ups = []
        for _, dep, aid in cand:
            a = self.advs[aid]
            eco, pkg = a["ecosystem"], a["package"]
            if any(u["deployment_id"] == dep and u["ecosystem"] == eco and u["package"] == pkg for u in ups):
                continue
            opts = [t for t in self.targets_closing(dep, aid)]
            opts_sorted = []
            for t in opts:                       # insertion sort by the ecosystem order
                i = len(opts_sorted)
                while i > 0 and vers.cmp(eco, opts_sorted[i - 1], t) > 0:
                    i -= 1
                opts_sorted.insert(i, t)
            for t in opts_sorted:
                trial = ups + [{"deployment_id": dep, "ecosystem": eco, "package": pkg, "version": t}]
                if self.slot_ids(trial) <= slots:
                    ups = trial
                    break
        return ups

    def targets_closing(self, dep, aid):
        a = self.advs[aid]
        eco, pkg = a["ecosystem"], a["package"]
        return [t for t in self.targets(dep, eco, pkg) if not vers.inside(eco, t, a["ranges"])]
