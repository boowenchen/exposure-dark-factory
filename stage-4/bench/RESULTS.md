# Plan-quality bench results (stage 3)

Stage-1 and stage-2 results stay in `stage-1/bench/RESULTS.md` and `stage-2/bench/RESULTS.md`.
Here, `bench/sim.py` plays seeded `world_3.make_quarter` quarters (imported read-only from
`/srv/df/released/stage-3`) against an in-process model of the service. The model orders
versions with the world's `order`, ranks requirement bounds in the required package's ranks,
and hands the Go policy per-package ranks through `bench/plancli`, as the product does. The
world holds every plan to stage-3 rules 3 and 4 (requirements of and on upgraded packages,
rule 4 over sets of one deployment's upgrades, its own exact search). `policy.Check`
re-checks each plan too.

Baseline is the stage-3 starting policy (spec "A starting policy", Coordinator rulings on the
walk and the tie among fewest-upgrade sets). Plan v1 (a3be11c) is the stage-2 greedy seed,
each seeded upgrade kept alone when rule 3 allows it or with the fewest supporting upgrades
of its deployment, then the starting policy's completion (which also gives rule 4).

Seeds 1-2 are development seeds; 101+ are held out. Profiles are world_3's `standard`,
`shared` (bundle waves on one shared window) and `staggered` (bundle waves with staggered
windows).

## Policy a3be11c

| Seed | Profile | Size | Baseline loss | Plan loss | Ratio | Invalid (world / Check) | Plan ms p50 / max | Baseline ms max | Check ms max |
|---|---|---|---|---|---|---|---|---|---|
| 1 (dev) | standard | default | 226,395,759 | 97,656,243 | 0.431 | 0 / 0 | 7.0 / 12.0 | 107.4 | n/m |
| 101 (held-out) | standard | default | 216,365,506 | 90,835,182 | 0.420 | 0 / 0 | 8.3 / 40.2 | 50.8 | n/m |
| 101 (held-out) | shared | default | 308,292,132 | 128,118,630 | 0.416 | 0 / 0 | 6.8 / 20.8 | 71.6 | 1.8 |
| 101 (held-out) | staggered | default | 301,519,750 | 127,118,663 | 0.422 | 0 / 0 | 7.6 / 15.5 | 39.3 | 1.9 |

Times cover the Go policy alone, in process (n/m: not measured in that run). On every quarter
Plan moves roughly twice as many deployment packages as the Baseline from the same slots.
Every day's plan passed the world's stage-3 rule 3/4 check and `policy.Check`; Check never reported an undecided (budget-exhausted) search. Whether Plan or
Baseline searches hit the budget is not yet instrumented.

## End to end against the product a668d90 (hub 1b65835)

`bench/e2e.py` plays world_3 quarters over HTTP against a local binary built from stage-3 at
hub 1b65835 (product code a668d90, `CGO_ENABLED=0 go build`), pinned to 2 CPUs with
`taskset -c 0,1`, with a fresh `DATA_DIR` per quarter; `world_3.audit` (stage-2 audit plus
reads of the past on day 0, every seventh day and the day before the last, all deployments)
runs at the end. Requests are sequential. Docker is not available in this environment.

| Seed | Profile | Product loss | Baseline loss (sim) | Ratio | Audit | Slowest request | Calls | Wall time |
|---|---|---|---|---|---|---|---|---|
| 101 | standard | 90,835,182 | 216,365,506 | 0.420 | pass | 0.667 s | 9,945 | 160 s |
| 101 | shared | 128,118,630 | 308,292,132 | 0.416 | pass | 0.561 s | 10,255 | 160 s |
| 101 | staggered | 127,118,663 | 301,519,750 | 0.422 | pass | 0.654 s | 10,149 | 156 s |

Every product loss equals the bench model's `plan` loss exactly. A rerun of `standard` with
per-endpoint timing: GET /exposures?as_of 0.906 s, GET /summary?as_of 0.626 s,
POST /advisories 0.266 s, POST /scans 0.202 s, POST /plans 0.195 s. The reads of the past
come close to the 1 s request limit at default size; they are the product's risk, reported
to the Implementer.

## Plan latency at the Verifier's full volume (DEFECT 2)

`POLICY_VOLUME=1 go test -run VolumeTiming ./policy` (policy/volume_test.go) builds the
Verifier's stress input in process: 300 deployments x 30 packages, 100 packages x 30
versions, every release requiring 0-10 packages of its ecosystem with random ranges, 600
advisories, slots 40. Run through /srv/df/ops/heavy, pinned to 2 CPUs, days 1-6.

| Policy | Plan max | Baseline max | Check max | Search limits hit |
|---|---|---|---|---|
| a3be11c | 15.1 s | 1.1 s | 4 ms | Plan yes |
| 3e9e759 (compiled search, limits) | 1.9 s | 1.1 s | 4 ms | yes |
| ad5469b (+ failure cache, compiled legality) | 504 ms | 445 ms | 8 ms | yes |
| this commit (direct single-upgrade check, per-deployment shared-slot stamp, limits 5k/150k nodes, 150 ms guard) | 199 ms | 153 ms | 10 ms | yes |

At this load the search limits bind every day (random requirements make most sets
infeasible, and proving it costs nodes); every plan still passes `Check` (rule 3, and
rule 4 holds or is ErrUndecided; slots are full here, so rule 4 is not in play). On world_3
the limits never bind: seed 101 standard gives the same losses as before (Plan 90,835,182,
Baseline 216,365,506), 0 budget-hit days, 0 invalid, Plan max 11 ms, Baseline max 32 ms.

## Largest size (policy 366df6e)

| Seed | Profile | Size | Baseline loss | Plan loss | Ratio | Invalid (world / Check) | Plan ms p50 / max | Baseline ms max | Check ms max | Limit-hit days |
|---|---|---|---|---|---|---|---|---|---|---|
| 201 (held-out) | staggered | largest (world_3.largest) | 1,427,440,883 | 447,062,580 | 0.313 | 0 / 0 | 7.3 / 17.0 | 32.8 | 2.5 | 0 / 0 |

## End to end against 4e50e32 (product with history fixes + policy 366df6e)

Same setup as the a668d90 run above (local binary, `taskset -c 0,1`, fresh `DATA_DIR`,
sequential requests, `world_3.audit` with reads of the past at the end).

| Seed | Profile | Product loss | Ratio to Baseline | Audit | Slowest request (endpoint) | Calls | Wall time |
|---|---|---|---|---|---|---|---|
| 101 | standard | 90,835,182 | 0.420 | pass | 0.168 s (POST /releases); POST /plans 0.154 s | 9,945 | 55 s |
| 101 | staggered | 127,118,663 | 0.422 | pass | 0.196 s (POST /scans); POST /plans 0.032 s | 10,149 | 59 s |

Losses equal the bench model's exactly. The reads of the past no longer appear among the
slowest endpoints (0.906 s for GET /exposures?as_of on a668d90).

| Seed | Profile | Size | Product loss | Ratio to Baseline (sim) | Audit | Slowest request (endpoint) | Calls | Wall time |
|---|---|---|---|---|---|---|---|---|
| 201 | staggered | largest | 447,062,580 | 0.313 | pass | 0.458 s (POST /scans); POST /plans 0.382 s | 24,311 | 164 s |

The largest quarter's product loss equals the in-process model's exactly. Every request
stays under 0.5 s on 2 pinned CPUs.
