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
