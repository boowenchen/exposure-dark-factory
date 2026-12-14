# Plan-quality bench results (stage 1)

Measured with `bench/sim.py`: the released stage-1 world simulator (`world_1.World`, imported
read-only from `/srv/df/released/stage-1`) plays seeded `make_quarter` quarters against an
in-process model of the service whose plans come from the Go policy via `bench/plancli`.
The world itself checks every plan against rules 3 and 4; `policy.Check` re-checks each one.

| Revision | Seeds | Size | Baseline (§14) loss | Plan loss | Ratio | Invalid plans | Plan time p50 / max |
|---|---|---|---|---|---|---|---|
| v1 (deferral-cost ranking per deployment+package) | 1, 2 (dev) | default (200 dep, 90 d) | 71,929,400 / 71,666,129 | 44,669,110 / 41,197,239 | 0.621 / 0.575 | 0 | ~0.9 ms / 2.5 ms |
| v1 | 101, 102, 103 (held-out comparison) | default | — | — | mean 0.617 (min 0.576, max 0.673) | 0 | — |
| v1 | 201 (held-out) | largest (300 dep, 180 d, 600 adv) | 238,200,784 | 116,867,789 | 0.491 | 0 | 1.6 ms / 3.1 ms |

Plan time is the Go policy alone (`Choose` + nothing else), measured in-process on this host;
service-side input building, persistence and serialization are not included.

## v2: MinGap 5 (charge every deferral at least 5 days)

Plans are congested (more closable pairs than slots), so a deferred exposure usually waits
longer than its deployment's next window, and fix-by days falling inside that wait matter.
Sweep on dev seeds 1-3, loss relative to v1 (MinGap 1): MinGap 2: 0.864, 3: 0.822, 4: 0.811,
**5: 0.807**, 6: 0.818, 7: 0.824, 14: 0.837, 30: 0.866, 60: 0.921. ExploitHorizon is flat
(10: 1.018, 90: 0.991, ∞: 0.986 at MinGap 1; 90 at MinGap 4: 1.006 vs 30), so it stays 30.

| Revision | Seeds | Size | Ratio vs §14 baseline | Invalid plans | Plan time p50 / max |
|---|---|---|---|---|---|
| v1 | 101-105 (held-out) | default | mean 0.620 (0.576-0.673) | 0 | — |
| v2 | 101-105 (held-out) | default | mean 0.513 (0.479-0.555) | 0 | — |
| v2 | 201 (held-out) | largest | 0.382 (91,098,658 vs 238,200,784) | 0 | 1.3 ms / 5.2 ms |

## End-to-end against the product binary (92d19c4 + policy determinism fix)

`bench/e2e.py` plays the world against the real service (binary run locally with `PORT` and a
scratch `DATA_DIR`; no docker access in this environment) and runs `world_1.audit` at the end.

| Seed | Size | Product loss | Model `plan` loss | §14 baseline loss (model) | Ratio | Audit | Slowest request | Calls |
|---|---|---|---|---|---|---|---|---|
| 101 | default | 33,592,859 | 33,592,859 | 60,511,049 | 0.555 | pass | 0.170 s | 5,092 |
| 102 | default | 38,920,958 | 38,920,958 | 78,840,320 | 0.494 | pass | 0.174 s | 5,113 |

The product's loss equals the bench model's exactly, so the model numbers above carry over.

## Final product hash 1486df1 (end to end)

Local binary built from 1486df1 (`go build`), fresh `DATA_DIR`, `bench/e2e.py` + `world_1.audit`.

| Seed | Size | Product loss | §14 baseline loss | Ratio | Audit | Slowest request | Calls |
|---|---|---|---|---|---|---|---|
| 101 | default | 33,592,859 | 60,511,049 | 0.555 | pass | 0.184 s | 5,092 |
| 102 | default | 38,920,958 | 78,840,320 | 0.494 | pass | 0.179 s | 5,113 |

Identical losses to 92d19c4 + 7f51e8f and to the bench model. The largest-size run on 1486df1 was
stopped by Coordinator ruling (DEFECT 5, superseded by 960b554).

## Final product code 960b554 (carried unchanged by 00427ae, which only changes Dockerfile, .dockerignore, RUN.md and a context script)

Local binary built from 960b554, fresh `DATA_DIR` per run, `bench/e2e.py` + `world_1.audit`. The
two runs below were played concurrently against two separate instances (extra host load).

| Seed | Size | Product loss | §14 baseline loss | Ratio | Audit | Slowest request | Calls | Wall time |
|---|---|---|---|---|---|---|---|---|
| 101 | default | 33,592,859 | 60,511,049 | 0.555 | pass | 0.124 s | 5,092 | 37 s |
| 102 | default | 38,920,958 | 78,840,320 | 0.494 | pass | 0.137 s | 5,113 | 39 s |
| 201 | largest (300 dep, 180 d, 600 adv) | 91,098,658 | 238,200,784 | 0.382 | pass | 0.171 s | 10,451 | 90 s |

All three losses equal the bench model's `plan` losses exactly; no rule-3/4 violation on any day.
