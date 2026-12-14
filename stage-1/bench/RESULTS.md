# Plan-quality bench results (stage 1)

Measured with `bench/sim.py`: the released stage-1 world simulator (`world_1.World`, imported
read-only from `/srv/df/released/stage-1`) plays seeded `make_quarter` quarters against an
in-process model of the service whose plans come from the Go policy via `bench/plancli`.
The world itself checks every plan against rules 3 and 4; `policy.Check` re-checks each one.

| Revision | Seeds | Size | Baseline (§14) loss | Plan loss | Ratio | Invalid plans | Plan time p50 / max |
|---|---|---|---|---|---|---|---|
| v1 (deferral-cost ranking per deployment+package) | 1, 2 (dev) | default (200 dep, 90 d) | 71,929,400 / 71,666,129 | 44,669,110 / 41,197,239 | 0.621 / 0.575 | 0 | ~0.9 ms / 2.5 ms |
