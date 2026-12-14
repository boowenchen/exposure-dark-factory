# Plan-quality bench results (stage 2)

Stage-1 results stay in `stage-1/bench/RESULTS.md`. Here, `bench/sim.py` plays seeded
`world_2.make_quarter` quarters (imported read-only from `/srv/df/released/stage-2`) against an
in-process model of the service. The model orders versions with the world's `order` and hands
the Go policy per-package ranks through `bench/plancli`, as the product does. The world checks
every plan against rules 3 and 4, counting slots as stage 2 does. `policy.Check` re-checks
each plan too.

## Policy 968118a (stage-2 v1: shared-slot greedy, stage-1 v2 valuation, MinGap 5)

| Seeds | Size | §14 (stage-2) baseline loss | Plan loss | Ratio | Invalid plans (world / Check) | Plan time p50 / max |
|---|---|---|---|---|---|---|
| 1 (dev) | default | 86,292,676 | 38,472,729 | 0.446 | 0 / 0 | 0.58 / 1.3 ms |
| 2 (dev) | default | 33,545,621 | 14,832,780 | 0.442 | 0 / 0 | 0.45 / 1.2 ms |
| 101 (held-out) | default | 53,325,461 | 22,307,718 | 0.418 | 0 / 0 | 0.56 / 1.6 ms |
| 102 (held-out) | default | 53,676,761 | 21,172,282 | 0.394 | 0 / 0 | 0.69 / 1.7 ms |
| 103 (held-out) | default | 53,979,363 | 18,836,416 | 0.349 | 0 / 0 | 0.60 / 8.3 ms |
| 201 (held-out) | largest (300 dep, 180 d, 600 adv) | 261,110,927 | 77,975,184 | 0.299 | 0 / 0 | 0.87 / 3.8 ms |

Plan time covers the Go policy alone, run in-process. On the held-out default seeds the Plan
moves 30-45 % more deployments per quarter than the baseline from the same slot counts,
because a shared slot pays for every deployment it closes something on.
