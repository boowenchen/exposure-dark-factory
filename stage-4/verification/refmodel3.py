"""Independent reference model of Exposure stage 3 (requirements, via, as_of history, rule 3/4 with
simultaneous upgrades, section-14 baseline as amended).  Written from the spec text only.

Readings (marked where the spec leaves room):
* a package A "requires" B on a deployment when the release (by same-version order) A runs lists B;
  top-level / via use the *listing* (not whether the requirement holds);
* via(P) = sorted names of top-level packages T (running, nobody running lists them) from which P is
  reachable through listing edges between running packages (P itself when top-level);
* rule 3 joint legality: after all of one deployment's upgrades are applied at once, every requirement of an
  upgraded package holds (the required package must be run, inside the range) and every requirement ON an
  upgraded package, listed by any running package (upgraded or not, at its new version), holds;
* rule 4: no non-empty set S of further upgrades of one deployment (packages not yet upgraded in the plan),
  jointly legal with that deployment's planned upgrades and fitting in the remaining slots, contains a
  closing upgrade of an open exposure;
* baseline walk = a full pass over the ranked list adding as it goes; a pass that added something is
  followed by another pass; a pass that added nothing falls back to the first exposure closable by a legal set.
"""
from __future__ import annotations

import copy
import itertools

import vers
from refmodel2 import Model as Model2, fix_days


class Model3(Model2):
    def __init__(self, body):
        super().__init__(body)
        self.reqs = {}              # (eco, pkg, text) -> [(package, {"introduced","fixed"})]
        for d in self.deps.values():
            d["last_scan_day"] = None
        self.snaps = []             # (day, state) after each accepted mutation
        self.base_state = self._state()
        self.imported_floor = None

    # ------------------------------------------------------------ history
    def _state(self):
        return {"deps": {k: {"criticality": d["criticality"], "windows": list(d["windows"]),
                             "packages": dict(d["packages"]), "last_scan_day": d["last_scan_day"]}
                         for k, d in self.deps.items()},
                "expo": copy.deepcopy(self.expo), "highest": self.highest}

    def _snap(self, day):
        self.snaps.append((day, self._state()))

    def state_at(self, as_of):
        st = self.base_state
        for d, s in self.snaps:
            if d <= as_of:
                st = s
        return st

    def as_of_ok(self, v):
        return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= self.highest and \
            (self.imported_floor is None or v >= self.imported_floor)

    # ------------------------------------------------------------ operations
    def release3(self, eco, pkg, ver, day, requires=()):
        st, c = self.release(eco, pkg, ver, day)
        if st == 201:
            self.reqs[(eco, pkg, ver)] = [(p, dict(r)) for p, r in requires]
            self._snap(day)
        return st, c

    def advise(self, *a, **k):
        r = super().advise(*a, **k)
        if r[0] == 201:
            self._snap(a[-1] if not k else k["day"])
        return r

    def flag(self, aid, day):
        r = super().flag(aid, day)
        if r[0] == 200:
            self._snap(day)
        return r

    def scan(self, dep, pkgs, day):
        r = super().scan(dep, pkgs, day)
        if r[0] == 200:
            self._snap(day)
        return r

    def yank(self, eco, pkg, ver, day):
        r = super().yank(eco, pkg, ver, day)
        if r[0] == 200:
            self._snap(day)
        return r

    def freeze(self, dep, frm, until, day):
        r = super().freeze(dep, frm, until, day)
        if r[0] == 201:
            self._snap(day)
        return r

    def commit_plan(self, day):
        super().commit_plan(day)
        self._snap(day)

    def change(self, dep, day, criticality=None, windows=None):
        if self.stale(day):
            return 409, "stale_time"
        d = self.deps[dep]
        if criticality is not None:
            d["criticality"] = criticality
        if windows is not None:
            d["windows"] = sorted(windows)
        self._bump(day)
        self._snap(day)
        return 200, None

    # ------------------------------------------------------------ requirement graph
    def listed(self, eco, pkg, text):
        """requirements the release of this version lists: [(package, range)]"""
        rel = self.find(eco, pkg, text)
        return self.reqs.get((eco, pkg, rel), []) if rel is not None else []

    def edges(self, packages):
        """packages: {(eco,pkg): text}.  Edges A->B between running packages, same ecosystem."""
        out = {}
        for (e, p), t in packages.items():
            out[(e, p)] = sorted({(e, rp) for rp, _ in self.listed(e, p, t) if (e, rp) in packages and rp != p})
        return out

    def via(self, packages, eco, pkg):
        edges = self.edges(packages)
        required = {b for bs in edges.values() for b in bs}
        tops = [k for k in packages if k not in required]
        res = []
        for t in tops:
            seen, stack = {t}, [t]
            while stack:
                x = stack.pop()
                for y in edges[x]:
                    if y not in seen:
                        seen.add(y)
                        stack.append(y)
            if (eco, pkg) in seen:
                res.append(t)
        return sorted({p for e, p in res if e == eco})

    # ------------------------------------------------------------ views (with as_of)
    def rows_at(self, as_of=None, highest=None):
        st = self._state() if as_of is None else self.state_at(as_of)
        day = self.highest if as_of is None else as_of
        out = []
        for (dep, aid) in sorted(st["expo"]):
            e, a = st["expo"][(dep, aid)], self.advs[aid]
            pk = st["deps"][dep]["packages"]
            out.append({"deployment_id": dep, "advisory_id": aid, "ecosystem": a["ecosystem"],
                        "package": a["package"], "version": e["version"], "via": self.via(pk, a["ecosystem"], a["package"]),
                        "opened_day": e["opened_day"], "fix_by": e["fix_by"],
                        "exploited": a["exploited_day"] is not None and a["exploited_day"] <= day,
                        "overdue": day > e["fix_by"]})
        return out

    def rows(self):
        return self.rows_at(None)

    def summary_at(self, as_of=None):
        st = self._state() if as_of is None else self.state_at(as_of)
        day = self.highest if as_of is None else as_of
        rows = self.rows_at(as_of)
        risk = 0
        for r in rows:
            a = self.advs[r["advisory_id"]]
            w = st["deps"][r["deployment_id"]]["criticality"] * a["severity"]
            if r["exploited"]:
                w *= 10
            if day > r["fix_by"]:
                w *= 5
            risk += w
        return {"day": day, "open_exposures": len(rows), "overdue": sum(r["overdue"] for r in rows),
                "exploited_open": sum(r["exploited"] for r in rows), "risk": risk}

    def summary(self):
        return self.summary_at(None)

    def deployment_at(self, dep, as_of=None):
        st = self._state() if as_of is None else self.state_at(as_of)
        d = st["deps"][dep]
        return {"deployment_id": dep, "team_id": self.deps[dep]["team_id"], "criticality": d["criticality"],
                "windows": sorted(d["windows"]),
                "packages": [{"ecosystem": e, "package": p, "version": t} for (e, p), t in sorted(d["packages"].items())],
                "last_scan_day": d["last_scan_day"]}

    # ------------------------------------------------------------ rule 3 joint legality
    def legal(self, dep, ups):
        """ups: {(eco,pkg): version text}; applied together to what dep runs"""
        new = dict(self.deps[dep]["packages"])
        new.update(ups)
        for (e, p), t in ups.items():
            for rp, rng in self.listed(e, p, t):
                v = new.get((e, rp))
                if v is None or not vers.inside(e, v, [rng]):
                    return False
            for (e2, p2), t2 in new.items():
                if e2 != e or p2 == p:
                    continue
                for rp, rng in self.listed(e2, p2, t2):
                    if rp == p and not vers.inside(e, t, [rng]):
                        return False
        return True

    def plan_ups(self, ups_list):
        """list of upgrade dicts -> {dep: {(eco,pkg): version}}"""
        out = {}
        for u in ups_list:
            out.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
        return out

    def eligible(self, dep, day):
        d = self.deps[dep]
        return day % 7 in d["windows"] and not self.frozen(dep, day)

    def _slots(self, per_dep):
        flat = [{"deployment_id": dep, "ecosystem": e, "package": p, "version": t}
                for dep, m in per_dep.items() for (e, p), t in m.items()]
        return self.slot_ids(flat)

    def open_exposures_of(self, dep):
        return [(d, aid) for (d, aid) in self.expo if d == dep]

    def closes_exposure(self, dep, eco, pkg, t):
        """upgrading to t closes some open exposure of dep"""
        for (d, aid) in self.expo:
            a = self.advs[aid]
            if d == dep and a["ecosystem"] == eco and a["package"] == pkg and not vers.inside(eco, t, a["ranges"]):
                return True
        return False

    def extension_sets(self, dep, per_dep, slots, must=None, limit=None):
        """all non-empty sets S (dict) of further upgrades of dep jointly legal with per_dep[dep] and within
        slots; if `must` = (eco,pkg), S must upgrade it to a closing version; otherwise S must close something."""
        base = dict(per_dep.get(dep, {}))
        pk = self.deps[dep]["packages"]
        free = [(e, p) for (e, p) in sorted(pk) if (e, p) not in base]
        opts = []
        for (e, p) in free:
            opts.append([None] + self.targets(dep, e, p))
        found = []
        for combo in itertools.product(*opts):
            s = {k: t for k, t in zip(free, combo) if t is not None}
            if not s:
                continue
            if must is not None:
                if must not in s or not self.closes_exposure(dep, must[0], must[1], s[must]):
                    continue
            elif not any(self.closes_exposure(dep, e, p, t) for (e, p), t in s.items()):
                continue
            trial = {**per_dep, dep: {**base, **s}}
            if self._slots(trial) > slots:
                continue
            if not self.legal(dep, {**base, **s}):
                continue
            found.append(s)
        return found

    def check_plan3(self, day, slots, ups):
        """[] when legal; else reasons.  Stage-2 checks (window/frozen/yank/known/newer/dup/slots) plus
        joint rule 3 and the replaced rule 4."""
        # reuse stage-2 individual checks but with rule 4 disabled (slots huge) to isolate rules 1-3
        bad = Model2.check_plan(self, day, 10 ** 9, ups, rule4=False) if ups else []
        if bad:
            return bad
        if self.slot_ids(ups) > slots:
            return [f"{self.slot_ids(ups)} slots > {slots}"]
        per = self.plan_ups(ups)
        for dep, m in per.items():
            if not self.legal(dep, m):
                return [f"{dep}: upgrades {m} break a requirement"]
        used = self._slots(per)
        if used < slots:
            for dep in self.deps:
                if not self.eligible(dep, day):
                    continue
                sets = self.extension_sets(dep, per, slots)
                if sets:
                    return [f"rule 4: {used}<{slots} slots but {dep} could add {sets[0]}"]
        return []

    # ------------------------------------------------------------ baseline (section 14, stage 3)
    def baseline3(self, day, slots):
        """returns (upgrades list, ambiguous flag)"""
        ranked = []
        for (dep, aid) in self.expo:
            if not self.eligible(dep, day):
                continue
            a = self.advs[aid]
            if not self.targets_closing(dep, aid):
                continue
            ranked.append((-self.weight(dep, aid, day), dep, aid))
        ranked.sort()
        per, ambiguous = {}, False
        while True:
            added = False
            for _, dep, aid in ranked:
                a = self.advs[aid]
                e, p = a["ecosystem"], a["package"]
                if (e, p) in per.get(dep, {}):
                    continue
                cl = self._sorted(e, self.targets_closing(dep, aid))
                for t in cl:
                    trial = {**per, dep: {**per.get(dep, {}), (e, p): t}}
                    if self._slots(trial) <= slots and self.legal(dep, trial[dep]):
                        per = trial
                        added = True
                        break
            if added:
                continue
            for _, dep, aid in ranked:
                a = self.advs[aid]
                e, p = a["ecosystem"], a["package"]
                if (e, p) in per.get(dep, {}):
                    continue
                sets = self.extension_sets(dep, per, slots, must=(e, p))
                if not sets:
                    continue
                best = min(len(s) for s in sets)
                cand = [s for s in sets if len(s) == best]
                cand = self._ordered(cand)
                per = {**per, dep: {**per.get(dep, {}), **cand[0]}}
                added = True
                break
            if not added:
                break
        ups = [{"deployment_id": dep, "ecosystem": e, "package": p, "version": t}
               for dep in sorted(per) for (e, p), t in sorted(per[dep].items())]
        return ups, ambiguous

    def _ordered(self, sets):
        out = []
        for x in sets:
            i = len(out)
            while i > 0 and self._setcmp(out[i - 1], x) > 0:
                i -= 1
            out.insert(i, x)
        return out

    @staticmethod
    def _setcmp(a, b):
        ka, kb = sorted(a), sorted(b)
        for x, y in zip(ka, kb):
            if x != y:
                return -1 if x < y else 1
            c = vers.cmp(x[0], a[x], b[y])
            if c:
                return c
        return 0

    def _sorted(self, eco, texts):
        out = []
        for t in texts:
            i = len(out)
            while i > 0 and vers.cmp(eco, out[i - 1], t) > 0:
                i -= 1
            out.insert(i, t)
        return out

    def loss_weight(self, dep, aid, day):
        return self.weight(dep, aid, day)
