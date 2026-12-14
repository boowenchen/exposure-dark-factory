"""Bench: play seeded quarters of the stage-1 world against an in-process model of the service
whose plans come from the Go policy (bench/plancli), and compare quarter loss (spec §11).

The world simulator is imported read-only from the released stage folder (EXPOSURE_RELEASED,
default /srv/df/released/stage-1); nothing of it is copied here. The model service implements
only what the world's quarter play needs: releases, advisories, exploit flags, scans, changes,
tokens, plans and the exposure list. It is a measuring device, not the product.

    python3 bench/sim.py --seeds 1-5 --policies "baseline;plan" [--size default|largest]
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

sys.path.insert(0, os.environ.get("EXPOSURE_RELEASED", "/srv/df/released/stage-1"))
import world_1 as world  # noqa: E402  pylint: disable=wrong-import-position

HERE = pathlib.Path(__file__).resolve().parent
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


def fix_by(opened: int, severity: int) -> int:
    return opened + next(days for floor, days in BANDS if severity >= floor)


class Planner:
    """The Go policy behind a pipe."""

    def __init__(self):
        binary = HERE / "plancli" / "plancli"
        subprocess.run(["go", "build", "-o", str(binary), "./bench/plancli"],
                       cwd=HERE.parent, check=True)
        self.proc = subprocess.Popen([str(binary)], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, text=True)

    def ask(self, request: dict) -> dict:
        self.proc.stdin.write(json.dumps(request) + "\n")
        self.proc.stdin.flush()
        return json.loads(self.proc.stdout.readline())

    def close(self):
        self.proc.stdin.close()
        self.proc.wait()


class Model:  # pylint: disable=too-many-instance-attributes
    """What the world needs of a service, in process."""

    def __init__(self, planner: Planner, policy: str, extra: dict | None = None):
        self.planner, self.policy, self.extra = planner, policy, extra or {}
        self.calls, self.slowest = 0, 0.0
        self.plan_micros: list[int] = []
        self.check_failures: list[str] = []

    def reset(self, body: dict) -> None:
        self.deps = {d["deployment_id"]: {"criticality": d["criticality"],
                                          "windows": list(d["windows"])}
                     for d in body["deployments"]}
        self.running = {d: {} for d in self.deps}
        self.releases: dict[str, set] = {}
        self.advisories: dict[str, dict] = {}
        self.by_pkg: dict[str, list] = {}
        self.open: dict[tuple, dict] = {}
        self.day = 0

    def close(self):
        pass

    # ---- exposures ----
    def refresh(self, dep: str, day: int) -> None:
        held = {}
        for pkg, v in self.running[dep].items():
            for aid in self.by_pkg.get(pkg, ()):
                if world.inside(v, self.advisories[aid]["ranges"]):
                    held[aid] = (pkg, v)
        for key in [k for k in self.open if k[0] == dep and k[1] not in held]:
            del self.open[key]
        for aid, (pkg, v) in held.items():
            e = self.open.get((dep, aid))
            if e:
                e["version"] = v
            else:
                self.open[(dep, aid)] = {"package": pkg, "version": v, "opened_day": day,
                                         "fix_by": fix_by(day, self.advisories[aid]["severity"])}

    # ---- HTTP surface used by world.World ----
    def post(self, path: str, token: str, body: dict, key: str):  # pylint: disable=unused-argument
        self.calls += 1
        day = body["day"]
        self.day = max(self.day, day)
        parts = path.strip("/").split("/")
        if parts == ["releases"]:
            self.releases.setdefault(body["package"], set()).add(body["version"])
            return 201, {"release": body}
        if parts == ["advisories"]:
            adv = {**body, "published_day": day, "exploited_day": None}
            self.advisories[body["advisory_id"]] = adv
            self.by_pkg.setdefault(body["package"], []).append(body["advisory_id"])
            for dep, pk in self.running.items():
                if body["package"] in pk:
                    self.refresh(dep, day)
            return 201, {"advisory": adv}
        if parts[0] == "advisories" and parts[2] == "exploited":
            self.advisories[parts[1]]["exploited_day"] = day
            return 200, {"advisory": self.advisories[parts[1]]}
        if parts[0] == "deployments" and parts[2] == "scans":
            self.running[parts[1]] = {p["package"]: p["version"] for p in body["packages"]}
            self.refresh(parts[1], day)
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

    def plan(self, day: int, slots: int) -> list:
        request = {
            "policy": self.policy, "day": day, "slots": slots, **self.extra,
            "deployments": [{"id": d, "criticality": r["criticality"], "windows": r["windows"],
                             "packages": self.running[d]} for d, r in self.deps.items()],
            "advisories": [{k: a[k] for k in ("advisory_id", "package", "ranges", "severity",
                                              "likelihood", "published_day", "exploited_day")}
                           for a in self.advisories.values()],
            "releases": {p: sorted(vs) for p, vs in self.releases.items()},
            "exposures": [{"deployment_id": d, "advisory_id": a, "opened_day": e["opened_day"],
                           "fix_by": e["fix_by"]} for (d, a), e in self.open.items()],
        }
        answer = self.planner.ask(request)
        if answer.get("error"):
            raise RuntimeError(answer["error"])
        self.plan_micros.append(answer["micros"])
        if answer["check"]:
            self.check_failures.append(f"day {day}: {answer['check']}")
        return answer["upgrades"]

    def get(self, path: str, token: str, **params):  # pylint: disable=unused-argument
        self.calls += 1
        assert path == "/exposures", path
        rows = [{"deployment_id": d, "advisory_id": a, **e,
                 "exploited": self.advisories[a]["exploited_day"] is not None,
                 "overdue": self.day > e["fix_by"]} for (d, a), e in sorted(self.open.items())]
        return {"exposures": rows, "has_more": False}


def seeds(text: str) -> list[int]:
    out = []
    for part in text.split(","):
        lo, _, hi = part.partition("-")
        out += list(range(int(lo), int(hi or lo) + 1))
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seeds", default="1-3")
    parser.add_argument("--policies", default="baseline;plan", help="; separated; name or name:{json params}")
    parser.add_argument("--size", default="default", choices=("default", "largest"))
    parser.add_argument("--extra", default="{}", help="JSON params for the plan policy")
    args = parser.parse_args()
    planner = Planner()
    sizes = {} if args.size == "default" else world.largest()
    results = []
    for seed in seeds(args.seeds):
        quarter = world.make_quarter(seed, **sizes)
        row = {"seed": seed}
        for policy in args.policies.split(";"):
            model = Model(planner, policy.split(":")[0],
                          json.loads(policy.split(":", 1)[1]) if ":" in policy
                          else json.loads(args.extra))
            started = time.monotonic()
            played = world.World(quarter, model)
            try:
                played.play()
                loss = played.result.loss
            except world.WorldError as error:
                loss = None
                model.check_failures.append(f"WORLD: {error}"[:300])
            row[policy] = {"loss": loss, "seconds": round(time.monotonic() - started, 1),
                           "plan_ms_p50": statistics.median(model.plan_micros) / 1000
                           if model.plan_micros else None,
                           "plan_ms_max": max(model.plan_micros, default=0) / 1000,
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
