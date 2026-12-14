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

## End to end against the product 368df13

`bench/e2e.py` plays world_2 quarters over HTTP against a local binary built from 368df13
(`CGO_ENABLED=0 go build`), pinned to 2 CPUs with `taskset -c 0,1`, with a fresh `DATA_DIR`
per quarter. `world_2.audit` runs at the end. Requests are sequential; the 50-in-flight burst
is the Verifier's E9 run. Docker is not available in this environment.

| Seed | Size | Product loss | §14 (stage-2) baseline loss | Ratio | Audit | Slowest request | Calls | Wall time |
|---|---|---|---|---|---|---|---|---|
| 101 | default | 22,307,718 | 53,325,461 | 0.418 | pass | 0.129 s | 6,171 | 47 s |
| 102 | default | 21,172,282 | 53,676,761 | 0.394 | pass | 0.156 s | 6,328 | 49 s |
| 103 | default | 18,836,416 | 53,979,363 | 0.349 | pass | 0.131 s | 6,331 | 47 s |
| 201 | largest (300 dep, 180 d, 600 adv, 4 ecosystems) | 77,975,184 | 261,110,927 | 0.299 | pass | 0.320 s | 12,810 | 120 s |

Every product loss equals the bench model's `plan` loss exactly. No rule-3/4 violation on any
day, by the world's own slot-aware check. The baseline losses come from the bench model's
`baseline` policy on the same quarters.

## Rerun on 0dc9fdb product code (hub db38c77)

The same setup as above, after 0dc9fdb changed `main.go` (empty ecosystem 422, yank day echo).
Losses are identical to 368df13: 101 22,307,718 (0.418), 102 21,172,282 (0.394),
103 18,836,416 (0.349), 201 largest 77,975,184 (0.299). The audit passes on all four. The
slowest request is 0.214 s at default size and 0.303 s at the largest.
