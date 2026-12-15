"""Bench: play seeded stage-4 quarters against an in-process model of the service whose plans
come from the Go policy (bench/plancli), and compare quarter loss (stage-1 spec §11 with the
stage-4 changes: severity of the day, accepted exposures weigh 0).

The world simulator is imported read-only from the released stage folder (EXPOSURE_RELEASED,
default /srv/df/released/stage-4); nothing of it is copied here. The model service implements
only what quarter play needs: releases, yanks, advisories with amendments, withdrawals and
late exploit flags (`since`), scans (a late scan does not change what a deployment runs now),
changes, tokens, freezes, acceptances and plans. Versions are ordered with the world's own
`order` (a measuring device, independent of the product's version package) and handed to the
policy as per-package ranks, as the product does.

The open exposures (opened_day, fix_by, accepted_until under the stage-4 moment model) are
not re-derived here: the model reads them from the world's own account of what the service
should show (`World.rows_at`), so the bench measures the policy on exactly the exposures a
correct service would hand it. `bench/e2e.py` measures the real product, whose loss should
equal this model's `plan` loss.

    python3 bench/sim.py --seeds 1-5 --policies "baseline;plan" [--size default|largest]
        [--profile standard|shared|staggered|interrupted]

A policy name may carry JSON params: `plan:{"ignore_acceptance": true}` hands the policy no
`accepted_until` (the stage-3 behaviour) to measure what acceptance handling is worth.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import statistics
import subprocess
import sys
import time

sys.path.insert(0, os.environ.get("EXPOSURE_RELEASED", "/srv/df/released/stage-4"))
import world_4 as world  # noqa: E402  pylint: disable=wrong-import-position

HERE = pathlib.Path(__file__).resolve().parent
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


def fix_by(opened: int, severity: int) -> int:
    return opened + next(days for floor, days in BANDS if severity >= floor)


class Planner:
    """The Go policy behind a pipe."""

    def __init__(self):
        binary = HERE / "plancli" / "plancli"
        # BENCH_MODROOT: a module root whose ./bench and ./policy are this stage's (the
        # stage folder itself once it has a go.mod).
        root = os.environ.get("BENCH_MODROOT", str(HERE.parent))
        subprocess.run(["go", "build", "-o", str(binary), "./bench/plancli"],
                       cwd=root, check=True)
        self.proc = subprocess.Popen([str(binary)], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, text=True)

    def ask(self, request: dict) -> dict:
        self.proc.stdin.write(json.dumps(request) + "\n")
        self.proc.stdin.flush()
        return json.loads(self.proc.stdout.readline())

    def close(self):
        self.proc.stdin.close()
        self.proc.wait()


def key_of(row: dict) -> str:
    return f"{row.get('ecosystem', 'plain')}/{row['package']}"


class Model:  # pylint: disable=too-many-instance-attributes
    """What the world needs of a service, in process."""

    def __init__(self, planner: Planner, policy: str, extra: dict | None = None):
        self.planner, self.policy, self.extra = planner, policy, extra or {}
        self.calls, self.slowest = 0, 0.0
        self.plan_micros: list[int] = []
        self.check_micros: list[int] = []
        self.budget_hits = 0
        self.check_failures: list[str] = []
        self.slot_use: list[tuple[int, int, int]] = []   # (slots, used, upgrades)

    def reset(self, body: dict) -> None:
        self.deps = {d["deployment_id"]: {"criticality": d["criticality"],
                                          "windows": list(d["windows"])}
                     for d in body["deployments"]}
        self.running: dict[str, dict] = {d: {} for d in self.deps}   # key -> text
        self.releases: dict[str, list] = {}          # key -> [text as released]
        self.requires: dict[tuple, list] = {}        # (key, text) -> [(dep key, range)]
        self.yanked: dict[str, set] = {}             # key -> {order tuple}
        self.freezes: dict[str, list] = {}           # dep -> [(from, until)]
        self.advisories: dict[str, dict] = {}
        self.by_pkg: dict[str, list] = {}
        self.scan_at: dict[str, int] = {}            # dep -> day of its latest scan
        self.acceptances = 0
        self.world = None                            # set once the World is built
        self.day = 0

    def close(self):
        pass

    # ---- HTTP surface used by world.World ----
    def post(self, path: str, token: str, body: dict, key: str):  # pylint: disable=unused-argument
        self.calls += 1
        day = body["day"]
        self.day = max(self.day, day)
        parts = path.strip("/").split("/")
        if parts == ["releases"]:
            k = key_of(body)
            self.releases.setdefault(k, []).append(body["version"])
            eco = k.split("/")[0]
            self.requires.setdefault((k, body["version"]), [
                (f"{eco}/{r['package']}", r["range"]) for r in body.get("requires") or []])
            return 201, {"release": body}
        if parts == ["yanks"]:
            k = key_of(body)
            self.yanked.setdefault(k, set()).add(world.order(k.split("/")[0], body["version"]))
            return 200, {"yank": body}
        if parts == ["freezes"]:
            self.freezes.setdefault(body["deployment_id"], []).append((body["from"], body["until"]))
            return 201, {"freeze": body}
        if parts == ["advisories"]:
            k = key_of(body)
            adv = {**body, "key": k, "published_day": day, "exploited_day": None}
            self.advisories[body["advisory_id"]] = adv
            self.by_pkg.setdefault(k, []).append(body["advisory_id"])
            return 201, {"advisory": adv}
        if parts[0] == "advisories" and parts[2] == "exploited":
            self.advisories[parts[1]]["exploited_day"] = body.get("since", day)
            return 200, {"advisory": self.advisories[parts[1]]}
        if parts[0] == "advisories" and parts[2] == "amendments":
            self.advisories[parts[1]].update(
                {f: body[f] for f in ("ranges", "severity") if f in body})
            return 200, {"advisory": self.advisories[parts[1]]}
        if parts[0] == "advisories" and parts[2] == "withdrawal":
            gone = self.advisories.pop(parts[1])
            self.by_pkg[gone["key"]].remove(parts[1])
            return 200, {"advisory": {**gone, "withdrawn_day": day}}
        if parts == ["acceptances"]:
            self.acceptances += 1
            return 201, {"acceptance": {k: body[k] for k in ("deployment_id", "advisory_id",
                                                              "until")} | {"from": day}}
        if parts[0] == "deployments" and parts[2] == "scans":
            if day >= self.scan_at.get(parts[1], -1):   # a late scan changes only the past
                self.scan_at[parts[1]] = day
                self.running[parts[1]] = {key_of(p): p["version"] for p in body["packages"]}
            return 200, {"deployment": {}}
        if parts[0] == "deployments" and parts[2] == "changes":
            for k in ("criticality", "windows"):
                if k in body:
                    self.deps[parts[1]][k] = body[k]
            return 200, {"deployment": {}}
        if parts == ["tokens"]:
            return 200, {"token": {"day": day}}
        if parts == ["plans"]:
            return 201, {"plan": {"day": day, "slots": body["slots"],
                                  "upgrades": self.plan(day, body["slots"])}}
        raise AssertionError(path)

    def ranks(self) -> dict:
        """key -> {order tuple: rank} over every version the plan input names."""
        texts: dict[str, set] = {}
        for k, vs in self.releases.items():
            texts.setdefault(k, set()).update(vs)
        for a in self.advisories.values():
            for r in a["ranges"]:
                texts.setdefault(a["key"], set()).update(
                    x for x in (r["introduced"], r["fixed"]) if x is not None)
        for pk in self.running.values():
            for k, v in pk.items():
                texts.setdefault(k, set()).add(v)
        for needs in self.requires.values():
            for k, r in needs:
                texts.setdefault(k, set()).update(
                    x for x in (r["introduced"], r["fixed"]) if x is not None)
        out = {}
        for k, vs in texts.items():
            eco = k.split("/")[0]
            orders = sorted({world.order(eco, v) for v in vs})
            out[k] = {o: i for i, o in enumerate(orders)}
        return out

    def plan(self, day: int, slots: int) -> list:
        ranks = self.ranks()

        def rank(k, text):
            return None if text is None else ranks[k][world.order(k.split("/")[0], text)]

        def named(k):
            eco, name = k.split("/")
            return {"ecosystem": eco, "package": name}

        released = {}   # (key, rank) -> text as released (first release of that version)
        rel_rows = []
        for k, vs in self.releases.items():
            eco = k.split("/")[0]
            for v in vs:
                r = rank(k, v)
                if (k, r) in released:
                    continue
                released[(k, r)] = v
                rel_rows.append({**named(k), "rank": r,
                                 "yanked": world.order(eco, v) in self.yanked.get(k, ()),
                                 "requires": [{"package": dk.split("/")[1],
                                               "range": [rank(dk, rg["introduced"]),
                                                         rank(dk, rg["fixed"])]}
                                              for dk, rg in self.requires[(k, v)]]})
        request = {
            "policy": self.policy, "day": day, "slots": slots, **self.extra,
            "deployments": [{"id": d, "criticality": r["criticality"], "windows": r["windows"],
                             "frozen": any(f <= day <= u for f, u in self.freezes.get(d, ())),
                             "packages": [{**named(k), "rank": rank(k, v)}
                                          for k, v in self.running[d].items()]}
                            for d, r in self.deps.items()],
            "advisories": [{"advisory_id": a["advisory_id"], **named(a["key"]),
                            "ranges": [[rank(a["key"], x["introduced"]), rank(a["key"], x["fixed"])]
                                       for x in a["ranges"]],
                            **{f: a[f] for f in ("severity", "likelihood", "published_day",
                                                 "exploited_day")}}
                           for a in self.advisories.values()],
            "releases": rel_rows,
            "exposures": [{"deployment_id": e["deployment_id"], "advisory_id": e["advisory_id"],
                           "opened_day": e["opened_day"], "fix_by": e["fix_by"],
                           "accepted_until": None if self.extra.get("ignore_acceptance")
                           else e["accepted_until"]}
                          for e in self.world.rows_at(day)],
        }
        answer = self.planner.ask(request)
        if answer.get("error"):
            raise RuntimeError(answer["error"])
        self.plan_micros.append(answer["micros"])
        self.check_micros.append(answer["check_micros"])
        self.budget_hits += bool(answer.get("budget_hit"))
        self.slot_use.append((slots, answer["slots_used"], len(answer["upgrades"])))
        if answer["check"]:
            self.check_failures.append(f"day {day}: {answer['check']}")
        return [{"deployment_id": u["deployment_id"], "ecosystem": u["ecosystem"],
                 "package": u["package"],
                 "version": released[(f"{u['ecosystem']}/{u['package']}", u["rank"])]}
                for u in answer["upgrades"]]

    def needs(self, key: str, v: str) -> list:
        """What the release of `key` that `v` is the same version as requires."""
        eco = key.split("/")[0]
        return next((r for (k, made), r in self.requires.items()
                     if k == key and world.same(eco, made, v)), [])

    def get(self, path: str, token: str, **params):  # pylint: disable=unused-argument
        self.calls += 1
        assert path == "/exposures" and not {"as_of", "known"} & set(params), (path, params)
        return {"exposures": self.world.rows_at(self.world.accepted), "has_more": False}


def seeds(text: str) -> list[int]:
    out = []
    for part in text.split(","):
        lo, _, hi = part.partition("-")
        out += list(range(int(lo), int(hi or lo) + 1))
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seeds", default="1-3")
    parser.add_argument("--policies", default="baseline;plan",
                        help="; separated; name or name:{json params}")
    parser.add_argument("--size", default="default", choices=("default", "largest"))
    parser.add_argument("--profile", default="standard", choices=world.PROFILES)
    parser.add_argument("--extra", default="{}", help="JSON params for the plan policy")
    args = parser.parse_args()
    planner = Planner()
    sizes = {} if args.size == "default" else world.largest(args.profile)
    results = []
    for seed in seeds(args.seeds):
        quarter = world.make_quarter(seed, profile=args.profile, **sizes)
        row = {"seed": seed, "profile": args.profile, "size": args.size}
        for policy in args.policies.split(";"):
            model = Model(planner, policy.split(":")[0],
                          json.loads(policy.split(":", 1)[1]) if ":" in policy
                          else json.loads(args.extra))
            started = time.monotonic()
            played = world.World(quarter, model)
            model.world = played
            try:
                played.play()
                loss = played.result.loss
            except world.WorldError as error:
                loss = None
                model.check_failures.append(f"WORLD: {error}"[:300])
            full = sum(1 for s, u, _ in model.slot_use if s and u >= s)
            row[policy] = {"loss": loss, "seconds": round(time.monotonic() - started, 1),
                           "plan_ms_p50": statistics.median(model.plan_micros) / 1000
                           if model.plan_micros else None,
                           "plan_ms_max": max(model.plan_micros, default=0) / 1000,
                           "check_ms_max": max(model.check_micros, default=0) / 1000,
                           "budget_hit_days": model.budget_hits,
                           "full_days": f"{full}/{len(model.slot_use)}",
                           "upgrades": sum(n for _, _, n in model.slot_use),
                           "acceptances": model.acceptances,
                           "invalid": model.check_failures[:3]}
        results.append(row)
        print(json.dumps(row), flush=True)
    planner.close()
    names = args.policies.split(";")
    base = names[0]
    for name in names[1:]:
        ratios = [r[name]["loss"] / r[base]["loss"] for r in results
                  if r[name]["loss"] is not None and r[base]["loss"]]
        if ratios:
            print(f"{name} vs {base}: mean loss ratio {statistics.mean(ratios):.4f} "
                  f"(min {min(ratios):.4f}, max {max(ratios):.4f}, n={len(ratios)})")


if __name__ == "__main__":
    main()
