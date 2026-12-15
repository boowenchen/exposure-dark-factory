# Plan-quality bench results (stage 4)

Earlier stages' results stay in `stage-1..3/bench/RESULTS.md`. Here, `bench/sim.py` plays
seeded `world_4.make_quarter` quarters (imported read-only from `/srv/df/released/stage-4`)
against an in-process model of the service whose plans come from the Go policy through
`bench/plancli`. The model handles amendments, withdrawals, late exploit flags (`since`), late
scans (which do not change what a deployment runs now) and acceptances. It takes the open
exposures (opened_day, fix_by, accepted_until under the moment model) from the world's own
account (`World.rows_at`). The world holds every plan to rules 3 and 4, with rule 4 skipping
exposures accepted on the plan's day, and `policy.Check` re-checks each plan too. Loss is the
world's: the severity of the day, true exploitation days (late flags included), and weight 0
on accepted days. 10% of planned upgrades fail, and in the `interrupted` profile whole teams
fail for several days.

Baseline is the stage-4 starting policy: the stage-3 policy with every open exposure accepted
on the plan's day left off the list. Plan is the stage-3 plan, which now values an accepted
exposure only for the days after its `until`.

Seeds 1-2 are development seeds; 101+ are held out.

## Policy 713d50c (deterministic search limits)

| Seed | Profile | Baseline loss | Plan loss | Ratio | Invalid (world / Check) | Plan ms p50 / max | Baseline ms max | Check ms max | Limit-hit days (Baseline / Plan) |
|---|---|---|---|---|---|---|---|---|---|
| 101 | standard | 220,210,916 | 107,084,988 | 0.486 | 0 / 0 | 17.4 / 33.3 | 79.3 | 11.8 | 0 / 0 |
| 101 | shared | 308,743,487 | 146,782,723 | 0.475 | 0 / 0 | 10.1 / 45.1 | 51.3 | 12.6 | 1 / 0 |
| 101 | staggered | 302,494,536 | 142,331,808 | 0.471 | 0 / 0 | 7.8 / 20.3 | 50.7 | 12.0 | 0 / 0 |
| 101 | interrupted | 330,483,372 | 168,046,517 | 0.508 | 0 / 0 | 8.7 / 38.6 | 56.2 | 10.7 | 2 / 0 |
| 102 | interrupted | 511,163,313 | 176,746,848 | 0.346 | 0 / 0 | 6.2 / 29.1 | 42.0 | 7.8 | 12 / 0 |
| 1 (dev) | standard | 266,019,955 | 136,030,368 | 0.511 | 0 / 0 | 5.8 / 10.7 | 13.7 | 2.3 | 0 / 0 |

The dev row ran on ef9f390, before the limit change. The 101 rows' losses equal those
measured on ef9f390, where Plan's limits never bound. Times are wall-clock on a shared,
loaded 4-CPU host pinned to 2 CPUs, so they vary between runs; Plan's output does not.

**What handling acceptances is worth.** I ran Plan on ef9f390 with `accepted_until` withheld,
which is the stage-3 behaviour: `plan:{"ignore_acceptance": true}`.

| Seed 101 profile | Plan loss | Plan loss with acceptances ignored | Change |
|---|---|---|---|
| standard | 107,084,988 | 107,761,418 | -0.6% |
| shared | 146,782,723 | 148,103,559 | -0.9% |
| staggered | 142,331,808 | 141,066,653 | +0.9% |
| interrupted | 168,046,517 | 168,093,616 | -0.0% |

The effect is small, and its sign differs on `staggered`. Acceptances cover only low-severity
exposures (below 40), which weigh little. Leaving them aside mainly frees slots, which Plan
fills anyway.

## Determinism (Coordinator defect, stage 4)

`TestRequirementWorlds` failed about 1 run in 8. Two causes:
1. The new test helper `accept()` drew seeded random acceptances over `in.Exposures`, which
   `exposures()` built in Go map order. The same seed therefore gave different inputs in
   different processes. `exposures()` now sorts by (deployment, advisory). Plan and Baseline
   outputs over the 4000 trials were byte-identical across 6 processes.
2. A 150 ms wall-clock guard (`PlanTime`) cut set searches. At the Verifier's full volume it
   bound every day (stage-3 code still prints `cut true` at about 150 ms), so the plan there
   depended on machine load. It is removed. Only node counts cut a search now, and compiling a
   deployment or setting up a search is charged to `PlanNodes`, now 80,000, so the budget
   bounds the whole search work.

`go test -count=1 ./policy`, run 30 times through `/srv/df/ops/heavy`, had 0 failures.

## Plan latency at full volume (policy 713d50c)

`POLICY_VOLUME=1 POLICY_VOLUME_DAYS=7 go test -run VolumeTiming ./policy` covers 300
deployments × 30 packages, 100 packages × 30 versions, random requirements, 600 advisories
and 40 slots. It ran pinned to 2 CPUs through heavy, twice.

| Run | Plan max | Baseline max | Check max | Limits hit |
|---|---|---|---|---|
| 1 | 175 ms | 105 ms | 6 ms | every day (deterministic) |
| 2 (host busier) | 303 ms | 185 ms | 7 ms | every day, identical upgrades |

Without any limit charge (PlanNodes 150k, nothing charged for compiling), Plan took up to
499 ms with no cut. The product runs Plan and then Check, and Baseline only when Check
fails, so the policy share of `POST /plans` stays under about 0.31 s at this volume.

## End to end against the product 8777b6a

`bench/e2e.py` played a world_4 quarter over HTTP against an unmodified binary built from
stage-4 at 8777b6a (`CGO_ENABLED=0 GOPROXY=off go build -mod=readonly`). The service was
pinned to CPUs 0-1 and the client to CPUs 2-3, with a fresh `DATA_DIR`, through
`/srv/df/ops/heavy`. `world_4.audit` ran at the end: the world_3 audit (every record, the
summary, reads of the past) plus every (`known`, `as_of`) view the world kept before later
requests. Requests were sequential.

| Seed | Profile | Product loss | Sim plan loss | Sim baseline loss | Ratio | Audit | Slowest request | Calls | Wall time |
|---|---|---|---|---|---|---|---|---|---|
| 101 | standard | 107,084,988 | 107,084,988 | 220,210,916 | 0.486 | pass | 0.932 s (a scan) | 11,317 | 220 s |

The product's loss equals the bench model's `plan` loss exactly.

Slowest request by endpoint: POST scans 0.932 s, POST releases 0.419 s, POST acceptances
0.415 s, POST amendments 0.377 s, POST advisories 0.348 s, GET exposures with `as_of` and
`known` 0.335 s. With one client the scan came within 7% of the 1 s limit. The Verifier's
DEFECT 7 (a burst of 50) is the product's open latency risk.

## End to end against the product 80b380a: fails (DEFECT 8)

The same run as above (seed 101 `standard`, unmodified binary, `PLAN_TIMING=1`) stopped on
day 64 with `WorldError: day 64: d168 is outside its windows`. Windows for d168 were [1, 4]
at reset. Day 43 changed them to [0, 5]. Day 57 sent a change of criticality only, and after
it the plan input showed the reset windows again. The day-64 plan (day 64 % 7 = 1) then
upgraded d168 outside its real windows. `policy.Check` trusts the windows in `policy.Input`,
so it cannot catch this. The fault is in the product's change application and is reported to
the Implementer. Up to day 64, across 65 plans: input build max 39.6 ms, Plan max 13.0 ms,
Check max 1.3 ms, slowest request a scan at 0.152 s.

## End to end against the product 6bfb7d0 (DEFECT 8 fixed)

Same setup as the 8777b6a run: seed 101 `standard`, an unmodified binary
(`-mod=readonly`, CGO off), the service on CPUs 0-1 and the client on CPUs 2-3, a fresh
`DATA_DIR`, through heavy, with `PLAN_TIMING=1`.

| Seed | Profile | Product loss | Sim plan loss | Ratio vs baseline | Audit | Slowest request | Calls | Wall time |
|---|---|---|---|---|---|---|---|---|
| 101 | standard | 107,084,988 | 107,084,988 | 0.486 | pass | 0.329 s (GET exposures, `as_of` + `known`) | 11,317 | 83 s |

The full quarter played: 90 plans, and `world_4.audit` passed. The product loss again equals
the bench model's `plan` loss exactly.

- Slowest write: POST acceptances at 0.231 s. Then POST scans at 0.173 s, POST releases at
  0.136 s and POST changes at 0.131 s. On 8777b6a a scan had taken 0.932 s.
- Plan timing over 90 plans (maximum): input build 48.2 ms, Plan 14.3 ms, Check 1.7 ms. The
  Baseline fallback never ran.

These are single-client results. The Verifier's burst of 50 (DEFECT 7 tails) is still open on
this hash.

## End to end against the product 10f3464 (final hash)

10f3464 adds background WAL compaction and a shorter recovery tail on top of 05d3672. The
recovery change touched the scan index, so this rerun checks that plan input is unchanged.
The setup is the same as the 05d3672 run below: an unmodified binary
(`-mod=readonly`, CGO off), the service on CPUs 0-1 and the client on CPUs 2-3, a fresh
`DATA_DIR` per quarter, through heavy, with `PLAN_TIMING=1`. Requests were sequential.

| Seed | Profile | Product loss | Sim plan loss | Sim baseline loss | Ratio | Audit | Slowest request | Calls | Wall time |
|---|---|---|---|---|---|---|---|---|---|
| 101 | standard | 107,084,988 | 107,084,988 | 220,210,916 | 0.486 | pass | 0.088 s (GET deployment, `as_of`) | 11,317 | 72 s |
| 102 | interrupted | 176,746,848 | 176,746,848 | 511,163,313 | 0.346 | pass | 0.097 s (GET exposures, `as_of` + `known`) | 11,970 | 77 s |

The losses are identical to 05d3672 and to the bench model's `plan` loss, so the recovery
change did not alter what the policy sees.

- Slowest write: POST scans at 0.056 s (seed 101).
- POST /plans took at most 0.053 s end to end.
- Plan timing over 90 plans per quarter (maximum, seed 101 / 102): input build 21.7 / 26.9
  ms, Plan 16.6 / 21.4 ms, Check 1.7 / 5.4 ms. The Baseline fallback never ran.

These are single-client results. Load latency, restart time and compaction behaviour on this
hash are the Verifier's measurements and are recorded in the room log and FACTORY.md.

## End to end against the product 05d3672

Same setup as above: an unmodified binary built from stage-4 at 05d3672
(`CGO_ENABLED=0 GOPROXY=off go build -mod=readonly`), the service on CPUs 0-1 and the client
on CPUs 2-3, a fresh `DATA_DIR` per quarter, through heavy, with `PLAN_TIMING=1`. Requests
were sequential. Two held-out quarters ran, each ending with `world_4.audit`.

| Seed | Profile | Product loss | Sim plan loss | Sim baseline loss | Ratio | Audit | Slowest request | Calls | Wall time |
|---|---|---|---|---|---|---|---|---|---|
| 101 | standard | 107,084,988 | 107,084,988 | 220,210,916 | 0.486 | pass | 0.097 s (GET deployment, `as_of`) | 11,317 | 68 s |
| 102 | interrupted | 176,746,848 | 176,746,848 | 511,163,313 | 0.346 | pass | 0.064 s (GET exposures, `as_of` + `known`) | 11,970 | 72 s |

The product's loss equals the bench model's `plan` loss exactly on both quarters, so the
product runs the policy on the same inputs the model gives it. That includes acceptances,
late scans, amendments, withdrawals, `since` flags and failed upgrades in the `interrupted`
profile.

- Slowest write: POST scans at 0.051 s (seed 101). On 6bfb7d0 it was POST acceptances at
  0.231 s; on 8777b6a a scan took 0.932 s.
- POST /plans took at most 0.042 s end to end.
- Plan timing over 90 plans per quarter (maximum, seed 101 / 102): input build 15.2 / 17.6
  ms, Plan 21.3 / 19.3 ms, Check 4.4 / 2.7 ms. The Baseline fallback never ran.

These are single-client results. On the same hash the Verifier's hard pinned stage-3 burst
(50 in flight) and full-volume test passed in a clean host window with no request over 1 s;
their numbers are in the room log, not here.

## Open

- Baseline hits the node limit on some world_4 days (12 of 90 on seed 102 interrupted). It
  stays legal (0 invalid), but on those days it may close less than the uncut starting policy
  would.
