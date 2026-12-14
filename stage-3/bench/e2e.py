"""End-to-end bench: play seeded quarters of the released stage-3 world (requires, via, reads of the past) against a running
service over HTTP (the real product), audit it, and report loss and latency.

    python3 bench/e2e.py --url http://127.0.0.1:18080 --seeds 101-105 [--size largest]
        [--profile standard|shared|staggered]

The world simulator is imported read-only from EXPOSURE_RELEASED (default
/srv/df/released/stage-3). Compare the loss with `bench/sim.py --policies "baseline;plan"` on
the same seeds: the service's loss should equal the model's `plan` loss exactly.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.environ.get("EXPOSURE_RELEASED", "/srv/df/released/stage-3"))
import world_3 as world  # noqa: E402  pylint: disable=wrong-import-position


def seeds(text: str) -> list[int]:
    out = []
    for part in text.split(","):
        lo, _, hi = part.partition("-")
        out += list(range(int(lo), int(hi or lo) + 1))
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True)
    parser.add_argument("--seeds", default="101-102")
    parser.add_argument("--size", default="default", choices=("default", "largest"))
    parser.add_argument("--profile", default="standard", choices=world.PROFILES)
    args = parser.parse_args()
    sizes = {} if args.size == "default" else world.largest(args.profile)
    for seed in seeds(args.seeds):
        quarter = world.make_quarter(seed, profile=args.profile, **sizes)
        service = world.Http(args.url)
        started = time.monotonic()
        row = {"seed": seed, "size": args.size, "profile": args.profile}
        try:
            played = world.World(quarter, service)
            while played.step():
                if played.day % 30 == 0:
                    print(f"seed {seed}: day {played.day}, {service.calls} calls, "
                          f"{time.monotonic() - started:.0f} s", file=sys.stderr, flush=True)
            world.audit(played)
            row["loss"] = played.result.loss
        except Exception as error:  # pylint: disable=broad-exception-caught
            row["broke"] = f"{type(error).__name__}: {error}"[:400]
        row.update(calls=service.calls, slowest_request_s=round(service.slowest, 3),
                   seconds=round(time.monotonic() - started, 1))
        service.close()
        print(json.dumps(row), flush=True)


if __name__ == "__main__":
    main()
