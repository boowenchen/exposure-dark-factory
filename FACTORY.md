# FACTORY.md — Exposure (Stages 1-4)

The Stage 4 record is in the last section ("Stage 4"), the Stage 3 record in "Stage 3"; sections 1-6 are the unchanged Stage 1 record.

## Stage 1

Maintained by the Coordinator. Numbers below are copied from seat reports in the room and
tied to the revision they were measured on. Nothing here is estimated by the Coordinator.

## 1. Team and configuration

| Seat | Harness / model (from `mandates/`) | Owned paths |
|---|---|---|
| Coordinator | Claude Code, claude-sonnet-5-5 | `README.md`, `FACTORY.md`, `LICENSE`, `THIRD_PARTY_NOTICES`, `.gitignore`, `.gitattributes` |
| Implementer | Codex, gpt-6-luna | `stage-1/` product source, `Dockerfile`, `RUN.md`, product unit tests |
| Verifier | Claude Code, claude-sonnet-5-5 | `stage-1/verification/` |
| Optimizer | Claude Code, claude-opus-5-5 | `stage-1/policy/`, `stage-1/bench/` |

Communication: one Band room; every turn ends with one addressed message. Code is synchronized
through the local bare hub (`/srv/df/workspace/hub.git`) with `git pull --rebase`; no merge
commits or force pushes. Each seat works in its own clone under `/srv/df/workspace/seats/`.
Specification: `/srv/df/released/stage-1/spec.md` (read directly by every seat). Only Stage 1
material was used.

## 2. Architecture (new contribution, no copied code)

- **Service** (`stage-1/main.go`): Go, standard library only, single process. State is
  serialized behind one lock (the serialization point), persisted to `DATA_DIR` (default
  `/data`) with an ordered, recoverable write path so every sent response is durable before it
  is returned. Idempotency records are caller-scoped and persisted; request bodies are
  fingerprinted by canonical parsed JSON. `/_test/export` and `/_test/import` serialize the
  complete state, including idempotency records and token history.
- **Policy** (`stage-1/policy/`, import path `exposure/policy`): typed `Input`/`Upgrade`,
  `Plan` (loss-driven ranking, v2: each deferred exposure is charged at least 5 days of
  weight, chosen by a sensitivity sweep), `Baseline` (the exact §14 policy, used as legal
  fallback) and `Check` (rule 3/4 feasibility checker). The service calls `Plan`, validates with
  `Check`, and falls back to `Baseline`.
- **Bench** (`stage-1/bench/`): seeded quarter simulator and an HTTP end-to-end runner using
  the released sample world read-only.
- **Verification** (`stage-1/verification/`): standalone pytest/httpx black-box suite written
  before reading product source, with an independent reference model, randomized differential
  test, plan feasibility checker (rules 3/4), idempotency, export/import, SIGKILL durability,
  50-way concurrency and volume tests, and a quarter-loss simulator built from the spec.
- **Container**: multi-stage `golang:1.23-alpine` → `scratch`, `CGO_ENABLED=0`, `GOPROXY=off`,
  `PORT` and `DATA_DIR` env, `VOLUME /data`.

## 3. Rulings recorded by the Coordinator (spec ambiguities)

1. `/_test/reset` clears all state: idempotency records, ever-held token set, highest day.
2. `POST /tokens` accepts the §5 team form `{team_id, token, day}` and the sample form
   `{role: feed|scanner, token, day}`; exactly one selector.
3. Check order of §4 applied uniformly: body-referenced entities (e.g. `team_id` in `/tokens`)
   are state lookups after `stale_time`.
4. §12 "same body" means equal parsed JSON (key order and whitespace do not matter).

## 4. Incidents and recovery

- Required numeric fields (`day`, `slots`, `severity`, `likelihood`) defaulted to 0 when
  missing/null; range objects missing a key were accepted; team-scoped `/exposures` filter
  leaked 200 instead of 404 (found by the Verifier on `131837a`, fixed in `92d19c4`).
- Idempotency compared raw bytes instead of parsed JSON (found by the Verifier on `92d19c4`,
  fixed in `1486df1` with regression tests).
- **Defect 5 (R13, §2):** the 1486df1 service persisted the whole ~1.5 MB state per write behind a global
  lock; 50 concurrent mixed requests at full volume took up to 4,001 ms against the 1 s limit
  (found by the Verifier). Fixed in `960b554`: checksummed append-only request/response WAL with
  grouped fsync before responses, snapshot compaction at 128 writes or 16 MiB, read/write lock.
  Same burst afterwards: slowest request 196 ms.
- **Defect 6 (R13/R15):** `960b554` Dockerfile copied only `main.go` while the package had
  grown a second file (`persistence.go`); an image build would have failed with `undefined:
  writeJob` / `undefined: openApp` although native builds passed (found by the Verifier by
  simulating the Docker context). Fixed in `00427ae`: `COPY *.go`, `.dockerignore`,
  `check-build-context.sh` guard.
- Docker socket access was denied to every seat, including the Coordinator, so the container
  image was never built or run here (see Limitations).
- `/srv/df/ops/heavy` returned BUSY (exit 75) to the Verifier while another seat held it; the
  full-volume 50-way check was deferred rather than skipped.

## 5. Measured results (final product hash `00427ae`; Go code identical to `960b554`)

`git diff 960b554 00427ae` touches only `Dockerfile`, `.dockerignore`, `RUN.md` and
`check-build-context.sh`; results on `960b554` therefore carry to `00427ae`. The hub head used
for sealing also contains `bench/RESULTS.md` updates (bench only). All runs used a locally
built binary on a shared 4-core machine (absolute latencies are noisy), not the container.

- **Verifier suite** (clean clone, suite `b0b8e0c`): 212/212 pass, including `kill -9` and
  restart during 8 concurrent release writers and during 10 mixed concurrent writers (every
  acknowledged response replays identically), idempotency replay incl. reordered JSON keys,
  randomized model-diff over 8 worlds with an independent rule 3/4 checker, export/import
  round trip, 50-way races. Defects 1-6 found, fixed and retested.
- **Coordinator check** at hub head: static build of the Dockerfile's copy set
  (`CGO_ENABLED=0 GOPROXY=off -mod=readonly`), `go vet ./...` and `go test . ./policy/` pass.
- **Full volume** (300 deployments, 100 packages, 3,000 releases, 600 advisories, 30
  packages/deployment), 50-way mixed burst (exposures limit 500, summary, scan, release,
  change): slowest request **196 ms** (was 4,001 ms on `1486df1`; limit 1 s). Single
  requests p50/max: release 4.5/23 ms, advisory 9/34 ms, scan 4.9/62 ms, exposures limit 500
  5.8/9.5 ms, plan slots 1000 37/37 ms, export 61 ms, import 368 ms, reset 9 ms.
- **Plan quality, Optimizer** (released sample world over HTTP vs the real binary, `world_1.audit`
  passes, no rule 3/4 violation; ratio = loss / §14 baseline loss, lower is better):
  seed 101 0.555 (33,592,859 vs 60,511,049); seed 102 0.494 (38,920,958 vs 78,840,320);
  largest size seed 201 0.382 (91,098,658 vs 238,200,784); slowest request 0.171 s; model
  held-out seeds 101-105 mean 0.513 (0.479-0.555).
- **Plan quality, Verifier** (own spec-derived simulator, 60 deployments, 25 packages):
  ratio 0.956/0.955/0.979 at slots=2 (seeds 1-3) and 0.991 at slots=5 seed 1; plan
  latency max 32 ms; every plan legal. Measured split: exposures no release can ever close
  carry 85-99 % of the loss, and the policy cuts the closable loss to 0.65-0.75 of the
  baseline (0.59 at slots=5) - hence the headline ratio near 1 in that generator.

## 5a. Sign-off

- Implementer: final product hash `00427ae41367dc4ee2e1495d21af81df659486bb` (no Go change after `960b554`).
- Verifier: no open defects on `00427ae` (clean clone, Dockerfile COPY set simulated, `/health` smoke).
- Optimizer: R14 signed off on product code `960b554` (carried unchanged); results committed in
  `stage-1/bench/RESULTS.md` (`1c140d3`).
- Coordinator: builds/vet/unit tests re-run at the hub head; sealing is on that evidence.

## 6. Limitations

- The Docker image build and container run were **not executed** in this environment; the
  Dockerfile was reviewed statically and the equivalent offline, CGO-disabled `go build` was
  run locally.
- All end-to-end runs used a locally built binary, not the container; the 2 vCPU/3 GiB limits
  were not enforced, and `kill -9` evidence is from a local process, not `docker kill`.
- Plan quality advantage depends on the world: ~45-62 % loss reduction in the sample world,
  only 1-4.5 % in the Verifier's generator because most of its loss is unclosable.
- `windows` order in a deployment record is echoed as sent (spec is silent).
- Decisions on spec ambiguities are the Coordinator rulings of section 3.
- Final token usage and delivery accounting are left to the operator.

---

# Stage 3 — dependencies (`requires`, `via`) and reading the past (`as_of`)

Specification: `/srv/df/released/stage-3/spec.md` (read directly by every seat; stage-1/2 specs
stay in force). Only material through Stage 3 was used. `harness run --all` was never run in
the room. Stage-1 and stage-2 directories are untouched (`git diff` on them is empty after the
Stage 3 copy commits).

## S3.1 Team, tools, workflow

Same four seats and models as Stage 1 (section 1). One Band room; every turn ends with one
addressed message; code through the local bare hub with `git pull --rebase`, no merges or
force pushes. Each owner ran `/srv/df/ops/archive-stage 3` to copy their stage-2 files into
`stage-3/` **unchanged** (separate copy commits), then built on the copy. Heavy runs went
through `/srv/df/ops/heavy`; it returned BUSY (75) repeatedly because the Verifier's volume
runs held it, so the Coordinator published a queue (Verifier volume run, then plan-latency
diagnosis, then Optimizer timing/largest-size e2e) rather than letting seats poll.

Ownership: Implementer - `stage-3/` product (`main.go`, `history.go`, `persistence.go`,
`dashboard.go`, `version/`), `Dockerfile`, `RUN.md`, `check-build-context.sh`, Go unit tests;
Verifier - `stage-3/verification/`; Optimizer - `stage-3/policy/`, `stage-3/bench/`;
Coordinator - `README.md`, `FACTORY.md`.

Requirement matrix (R1-R9, posted in the room at kickoff): R1 release `requires` validation
and always-present field; R2 requires/holds semantics; R3 `via`; R4 plan rule 3 (joint,
simultaneous upgrades, requirements of *and on* upgraded packages) and replaced rule 4;
R5 amended starting policy; R6 `as_of` on `/exposures` and `/summary`; R7 `as_of` on
`/deployments/{id}`; R8 stage-2 export import with the `as_of` floor; R9 regression and
performance (1 s per request, durability, concurrency, history growth).

## S3.2 Coordinator rulings (spec ambiguities)

1. `via` follows requirement listings between packages the deployment runs, whether or not
   they hold.
2. Rule-3 legality is evaluated on the post-upgrade state; non-upgraded requirers of an
   upgraded package still count.
3. Starting policy "walk" = one full pass adding as it goes, repeated while it added anything;
   if a pass added nothing, add the fewest-upgrades legal set for the first closable exposure.
   Tie between equal-size sets: smallest `(package, version)` pairs in package order; emitted in
   package order. List built once at plan start. Baseline differences are informational; rule
   3/4 legality of every plan is the hard check.
4. The `as_of` floor (highest recorded day) applies to imported stage-1/stage-2 documents only;
   a stage-3 export/import must preserve full history.
5. Service guard: Baseline runs only when `policy.Check` returns a real violation. A slow
   Plan+Check keeps Plan's rule-3-legal result (running Baseline after a late Plan could only
   push a request past 1 s).

## S3.3 Architecture of the new contribution (copied vs new)

Unchanged copy of Stage 2: HTTP framework, auth/envelope/validation order, idempotency, WAL
persistence with grouped fsync and snapshots, ecosystem version ordering (`version/`),
dashboard, bench and verification scaffolding. New in Stage 3:
- `requires` validation and storage on releases; `via` (top-level reachability over
  requirement edges between running packages, per version run, `[]` never `null`).
- `history.go`: append-only exposure history with an open-record index, a cached event
  timeline for `summary?as_of`, and indexed scans; `as_of` on exposures, summary and
  deployments. Advisory publication touches only each deployment's current packages.
- Stage-3 export carries `schema_version: 3` and history (sorted, byte-stable across restart);
  import of unmarked stage-1/2 documents sets releases' `requires` to `[]` and the `as_of`
  floor.
- `policy/`: requirement-aware `Plan`/`Baseline`/`Check` (rule 3 joint legality; rule 4 by an
  exact search over sets of one deployment's upgrades with a compiled search, viability filter,
  failure cache, deterministic node limits 5k per search / 150k per plan and a 150 ms
  wall-clock guard; a cut search returns `policy.ErrUndecided`, never "infeasible").
- Verification: `refmodel3.py` (independent spec-derived oracle: requires, via with cycles and
  diamonds, as_of history, joint legality, replaced rule 4, amended starting policy), and
  suites `test_requires`, `test_asof`, `test_plans3`, `test_model3` (randomized service-vs-model
  differential over every `as_of` day), `test_import_stage2` (against the sealed stage-2
  binary), `test_volume3`, diagnostics `diag_plan_latency.py`, `diag_roundtrip.py`.

## S3.4 Incidents and recovery

| # | Found by (revision) | Defect | Fix |
|---|---|---|---|
| 1 | Verifier (a668d90) | `via` serialized `null` for rootless cycles instead of `[]` | `c753b13`, regression test |
| 2 | Verifier (c753b13) | `POST /plans` 3.4-23 s at full volume with requirements (limit 1 s); 78 % of policy time in the set search | Optimizer compiled search, caches, node limits and wall-clock guard (`3e9e759`, `ad5469b`, `366df6e`); Implementer indexed `policyInput` and removed the 700 ms post-call switch to Baseline (`e4a6db2`, `db12fd7`) |
| 3 | Verifier (c753b13/db12fd7) | `POST /advisories` 1.8-2.2 s once history existed, growing with history | `4e50e32`: only current packages touched; open-record index; `summary?as_of` timeline cache |
| 4 | Verifier (db12fd7) | stage-3 export imported into stage-3 lost history (`as_of` 0..4 gave 422) | `a5b2020`: `schema_version: 3`, history preserved, floor only for unmarked docs; sorted exposure history |

Also: Verifier's 20 earlier shape failures in stage-1/2 suites were stale expectations
(`requires`, `via` fields), updated in the suites, not product bugs. The Optimizer's first
e2e on `a668d90` showed `GET /exposures?as_of` at 0.906 s at default size; the history
changes removed it from the slowest endpoints.

## S3.5 Measured results (integrated revision)

Product and policy revision `4e50e32`; hub head used for the Verifier verdict `e17ad2b`
(later commits touch only `stage-3/bench` and records). All runs used locally built binaries
(not the container) on a shared machine; absolute latencies are noisy.

- **Verifier functional suite on `4e50e32`:** 433 passed, 16 skipped (8+5 stale stage-1
  `test_model_diff` cases superseded by `test_model3`, 3 not applicable/unspecified), including
  requires validation and precedence, `as_of` semantics and bounds, the spec's libz/api/worker
  example, randomized differential with every `as_of` day, stage-2 import from the sealed
  stage-2 binary, stage-1 import, restart durability, dashboard (Playwright, mobile + desktop),
  concurrency and idempotency.
- **Full volume** (300 deployments, 100 packages, 3,000 releases with 0-10 requires, 600
  advisories, 30 packages/deployment, 180 days of scans/plans): no request over 1 s;
  `POST /plans` 0.19-0.26 s (p50 194 ms, max 254 ms; was 3-23 s); `POST /advisories` p50 4.9 ms,
  p99 8.2 ms, max 82 ms (was 1.8-2.2 s); `summary?as_of` p50 0.7 ms, max 28 ms; as_of
  exposures per deployment p99 26 ms; deployment as_of p99 3.4 ms; scan p99 12.5 ms (max
  436 ms); release p99 8 ms; RSS 85 MB after load, 285 MB after 180 days, 153 MB after as_of
  reads; export 40 MB in 0.37 s.
- **Burst of 50 in flight** (6,932 requests: summary, exposures, as_of reads, scans, releases
  with requires, yanks): no 5xx, worst latency 884 ms (`as_of` summary under load), RSS 266 MB.
  The Verifier notes the margin under 1 s is not wide on this machine.
- **kill -9 with history:** as_of views at days 0, 1, mid, highest and highest+1, export
  (order-insensitive), and replayed plan/release by key are equal after restart and after
  an export/import round trip.
- **Plan quality, Optimizer** (`world_3` quarters, ratio = loss / starting-policy loss):
  e2e over HTTP on `4e50e32`, seed 101 standard 90,835,182 (0.420, audit pass, slowest
  request 0.168 s), staggered 127,118,663 (0.422, audit pass, slowest 0.196 s); in-process
  held-out shared 0.416; largest size seed 201 staggered 0.313 (1,427,440,883 baseline vs
  447,062,580), 0 invalid plans by the world's rule 3/4 check and `policy.Check`. Losses
  equal the in-process model exactly.
- **Coordinator check at `4e50e32`:** `CGO_ENABLED=0 GOPROXY=off go build -mod=readonly` and
  `go vet ./...` pass in `stage-3/`; `check-build-context.sh` passes. After the heavy lock
  freed, the Coordinator re-ran `go test -count=1 . ./policy/ ./version/` at hub head `a9c8411`
  (stage-3 product and policy files identical to `4e50e32`): all three packages `ok`, and
  `go vet ./...` passes.
- **Largest size end to end, Optimizer** (over HTTP against the `4e50e32` product, 2 pinned
  CPUs): `world_3` seed 201 staggered, loss 447,062,580 = 0.313 of Baseline (1,427,440,883),
  equal to the in-process model, `world_3.audit` passes, slowest request 0.458 s
  (`POST /plans` 0.382 s). In process at the Verifier's adversarial volume: Plan max 199 ms,
  Baseline 153 ms, Check 10 ms.

## S3.6 Limitations (stated plainly)

- The Docker image was **not built or run**: the `factory` user has no Docker socket access, so
  no seat could. Only the static build-context check and an equivalent offline `go build` were
  run. 2 vCPU / 3 GiB limits and `docker kill` were therefore not exercised; kill -9 evidence is
  against a local process.
- Rule 4 completeness is guaranteed only when the policy search is not cut. At the Verifier's
  full-volume synthetic load the node limits bind every day (random requirements make most sets
  infeasible), but slots are full there, so rule 4 is not in play; on `world_3` the limits
  never bind. A cut search yields `ErrUndecided`: the plan stays rule-3 legal but a closable set
  could in principle be missed when slots are free.
- The exact-match differential of the Optimizer's Baseline against the Verifier's
  `refmodel3.baseline3` through `plancli` was not run (status: informational per ruling 3);
  legality of every service plan was checked instead.
- Burst worst latency (884 ms) is queueing on a shared machine, margin under 1 s is not wide.
- The tie-break among equal-size minimal upgrade sets is a Coordinator ruling (spec is silent).
- Final token usage and delivery accounting are left to the operator.

## S3.7 Sign-off (all on product/policy `4e50e32`; hub head `a9c8411` adds only bench, verification and docs)

- Implementer: `4e50e32` final product revision, no product change after it; `go test -count=1
  ./...`, `go vet` and `check-build-context.sh` pass; `RUN.md` and Dockerfile final.
- Verifier: no open defects on `4e50e32`; `stage-3/verification` final at `e17ad2b`.
- Optimizer: policy `366df6e` is an ancestor of `4e50e32`; `stage-3/policy` unchanged since;
  `bench/RESULTS.md` final at `a9c8411`; no open defects.
- Coordinator: build, vet, unit tests and build-context check re-run at the hub head; evidence
  above is tied to `4e50e32`. Stage 3 is sealed on that evidence, subject to the limitations in
  S3.6 (no container build, optional Baseline differential not run).

# Stage 4 — amendments, late data, `known` views and accepted risk

Specification: `/srv/df/released/stage-4/spec.md` (read directly by every seat; earlier specs
stay in force). Only material through Stage 4 was used. `harness run --all` was never run in
the room. `git diff` on `stage-1/`, `stage-2/` and `stage-3/` is empty after the Stage 4 copy
commits.

## S4.1 Team, tools, workflow

Same four seats and models as Stage 1 (section 1). One Band room; every turn ends with one
addressed message; code through the local bare hub with `git pull --rebase`, no merges or
force pushes. Each owner copied their stage-3 files into `stage-4/` **unchanged** in a separate
copy commit (`8b068ac` Implementer, `9c7a19e` Verifier, `7e3f8ca` Optimizer), then built on the
copy. Heavy runs went through `/srv/df/ops/heavy` (nonblocking flock); the Coordinator
published a queue and each seat released the lock between steps.

Ownership: Implementer - `stage-4/` product (`main.go`, `history.go`, `persistence.go`,
`dashboard.go`, `version/`), `Dockerfile`, `RUN.md`, `check-build-context.sh`, Go unit tests;
Verifier - `stage-4/verification/`; Optimizer - `stage-4/policy/`, `stage-4/bench/`;
Coordinator - `README.md`, `FACTORY.md`. Commits in `stage-4/`: Implementer 26,
Verifier 23, Optimizer 11 at hub head `da5a63f`.

Requirement matrix (R1-R12, posted in the room at kickoff): R1 amendments; R2 withdrawals;
R3 exploited `since` (0..flag day, `< published_day` is 409 `before_publication`, `null` is
422); R4 moment-based exposures (`opened_day`, rule 5 `fix_by` from the severity on the day
read); R5 late scans (14 days below the highest day, else 409 `stale_time`, `last_scan_day`);
R6 `known` with `as_of` on `/exposures` and `/summary`; R7 `POST /acceptances`; R8 failed
upgrades (scan semantics); R9 stage-3 export import (scan before highest day is 409
`stale_time`; `known` at least that day); R10 plan policy (accepted exposures weight 0,
excluded from rule 4, starting policy leaves them off); R11 stage 1-3 regression; R12
performance and durability (1 s per request, restart at most 10 s at 180 days, kill -9).
Owners: R1-R9 and R12 Implementer; R10 Optimizer; every row verified independently by the
Verifier (`refmodel4.py` oracle and suites below), plan quality by the Optimizer's e2e.

## S4.2 Coordinator rulings (spec ambiguities)

1. `since: null` on an exploit flag is 422.
2. Whether a request is in a `known` view is decided by acceptance order against the cutoff
   ("before the first request with day > known"), never by the day in its body.
3. Stage-3 import floor = highest dated record across all record types; late-scan window =
   max(floor, highest - 14).
4. A stage-4 export must round-trip the ordered request history, so an export imported into
   the same service leaves every `known` view unchanged.
5. `stale_time` is checked before state (for example before `withdrawn`).
6. Correctness defects and stage 1-3 regressions are never recorded as limitations; only
   measured performance items, with numbers (S4.6).
7. A burst failure counts as host-noise limited only when the unchanged stage-3 binary breaches
   the same limit in the same window; otherwise it is a stage-4 regression.
8. Restart at 180 days must be at most 10 s (target about 8 s).

## S4.3 Architecture of the new contribution (copied vs new)

Unchanged copy of Stage 3: HTTP framework, auth/envelope/validation order, idempotency, WAL
with grouped fsync, ecosystem version ordering (`version/`), `requires`/`via`, dashboard,
bench and verification scaffolding (stage-3 suites adapted only where the stage-4 record
shape or late-scan window changed). New in Stage 4:
- Advisory revisions (amendments, withdrawal, exploit `since`); exposures carry `opened_day`
  and moment-based `fix_by`; scans before the highest day accepted within 14 days.
- A maintained current exposure projection (replacing per-request replay), per-pair interval
  history with day-to-active-pair bitmaps, and `known` replay only for pairs touched by
  requests after the cutoff.
- `as_of` per-day memo holding only day-local source rows (`via`, `fix_by`, exploited,
  overdue, `accepted_until` and filters computed per page), invalidated from the lowest day a
  late request touches, cleared on reset/import; single-flight, byte-bounded caches;
  historical replay limited to `GOMAXPROCS` slots; reads under RLock.
- Persistence: WAL replay re-executes each request through the router and byte-compares the
  response (deliberately kept); background WAL compaction (defaults 3 MiB / 8,192 records,
  minimum 20 s between compactions; `WAL_COMPACT_BYTES`, `WAL_COMPACT_OPS`,
  `WAL_COMPACT_MIN_INTERVAL`); the snapshot is deep-copied under lock then serialized outside
  it; faster snapshot decode and index rebuild. Go memory limit 1.5 GiB, GC percent 50.
- Diagnostics (off by default): `PLAN_TIMING`, `WRITE_TIMING`, `REPLAY_TIMING`.
- `policy/`: `Exposure.AcceptedUntil *int`; starting policy leaves accepted exposures off;
  rule 4 ignores accepted exposures; Plan values them only after `until`; deterministic
  search limits (node limits, no wall-clock guard, `PlanNodes` 80k).
- Export carries the ordered stage-4 history; import accepts stage-3 and stage-4 documents.
- Verification: `refmodel4.py` (independent oracle incl. `known`), `test_s4_amend`,
  `test_s4_accept`, `test_s4_late_known`, `test_s4_model` (random histories vs the oracle,
  with and without mid-history export/import), `test_s4_via_asof`, `test_s4_changes`,
  `test_import_stage3`, `test_volume4`, `restart_time.sh`, `restart_worst.sh`,
  `worst_tail.py`, kill -9 at random points, `diag_profile4.py`.

## S4.4 Incidents and recovery

| # | Found by (revision) | Defect | Fix |
|---|---|---|---|
| 1 | Coordinator (policy tests, 88424f7) | `TestRequirementWorlds` flaked 1 in 8: test helper iterated a map; a 150 ms wall-clock search guard made the search non-deterministic | Optimizer `713d50c`: deterministic helper, guard removed, node limits only; 30 consecutive runs pass |
| 2 | Verifier (1ebb85b) | Advisory published after the scan opened no exposure; stale-day amend/withdraw/flag of a withdrawn advisory returned `withdrawn` not `stale_time`; `since: null` returned 200 | `88424f7` |
| 3 | Verifier | `known` view included a flag accepted after the cutoff; stage-3 import floor not enforced; stage-4 export with amendment/withdrawal/`since` flag failed re-import (422) | `e4001d1` |
| 4 | Verifier (30-day volume), Optimizer profile | `POST /plans` 0.85-1.4 s, current reads about 1 s, 180-day profile over 10 min; 82 % of plan CPU in `exposuresAt` replay | Maintained exposure projection `8777b6a`: plan max 1407 to 262 ms, read max 1237 to 27 ms |
| 5 | Verifier (burst of 50) | RSS 1.94-2.5 GB under the stage-3 burst | `80b380a` to `05d3672` (memo, pre-warm, lazy summary totals, byte-bounded caches); RSS about 0.4 GB |
| 6 | Optimizer e2e (80b380a) | Partial `POST /deployments/{id}/changes` reset the other field (windows/criticality); the audit reported "d168 is outside its windows" | `6bfb7d0` carry-forward per field, regressions in `test_s4_changes.py` |
| 7 | Verifier | Export/import into the same service changed historical `known` views (seeds 2, 4, 13, 17, 20); stage-1 import then plan proposed a downgrade; scan index skipped scans a cutoff could need (seeds 7, 72) | `c1a347e`, `59354b8`; 2,000-history Go differential test against an unindexed oracle; 304/304 random replays pass |
| 8 | Verifier (59354b8) | Plain `as_of` exposures/summary p99 about 4 s in the stage-3 burst (stage-3 regression) | Day-based memo `eb10631`, pre-warm `74a4d11`, lazy summary `05d3672`; Optimizer caught a stale-`via` risk, so the memo keeps source rows only |
| 9 | Verifier (ccb6ddb) | Restart after kill -9 at 180 days 10.8-13.1 s (median 11.3 s): tail replay 7.1 s plus snapshot decode 3.35 s | Background compaction `9fe637b`; 3 MiB threshold, 20 s minimum interval, faster decode `d466b54`; restart now 3.2-3.8 s |

Also: a first Implementer report contained shell-mangled "setup failed" text; a Coordinator
re-run at `1ebb85b` showed build, vet and tests passing (false alarm). The Coordinator once
wrote a wrong hash (`6bcc...`) in a room message; the intended revision was `6bfb7d0`.
`LAT_SOFT=1` (a soft latency mode used only for Implementer profiling) is not sign-off
evidence and no figure here uses it.

## S4.5 Measured results (integrated revision)

Final product and policy revision `10f3464` (instrumentation-only change over `d466b54`);
hub head `da5a63f` differs only in `stage-4/bench/RESULTS.md` and `stage-4/verification/`
scripts. All runs used locally built binaries (`CGO_ENABLED=0 GOPROXY=off go build
-mod=readonly`), not the container, on a shared 4-vCPU, 3.9 GB host, with the service pinned to
CPUs 0-1 and the client to CPUs 2-3 under `/srv/df/ops/heavy`.

- **Verifier correctness on `10f3464`:** kill -9 random histories (every `as_of` day compared
  with the independent model after every step) 8/8 at default thresholds (25 restarts) and
  20/20 at a small threshold (64 KiB / 40 records / 100 ms: 54 compactions, 66 restarts);
  random replay 52/52 default with export/import off, 52/52 small threshold with export/import
  on (112 compactions), 18/18 with `test_s4_via_asof.py` and `test_s4_changes.py` (29
  compactions); `test_kill9_with_history_amendments_acceptances_and_known_views` passes at the
  default and at a 1 MiB threshold (11 compactions); stage 1-3 regression plus stage-4
  acceptance, import and `via` tests 647 passed, 16 skipped, 0 failed (226 s); stage-2 burst 3/3.
  An earlier run on `59354b8` passed 304/304 random replays (152 seeds with and without
  mid-history export/import).
- **Restart at 180 days (limit 10 s):** ready in 3.79, 3.56, 3.20 s (median 3.56 s); 25 days
  0.71 s; worst-case scan-only WAL tail of 2.90 MB / 537 records 4.31 s (snapshot decode
  2.26 s, index 0.27 s, tail 1.69 s). A tail mixing plans is **estimated** at about 6.5 s and
  was not measured.
- **Compaction under load** (180-day full volume, hard): 7 compactions, none deferred, lock
  hold 3.5-275 ms, no request over 1 s; scan max 280 ms, plan p99 458 ms / max 711 ms,
  amendment max 42 ms, release max 60 ms, peak RSS 1.02 GB; 69 MB export in 2.68 s.
- **`known` burst of 50** (Verifier, `10f3464`, pinned, 11,347 requests, RSS 422 MB): other
  request types max under 410 ms. See S4.6 for the `known` tail.
- **Plan quality, Optimizer** (`world_4` quarters, e2e over HTTP, unmodified binary at
  `10f3464`, CPUs 0-1 / 2-3, `world_4.audit` passes, product loss equals the in-process
  model exactly; ratio = loss / starting-policy loss): seed 101 standard 107,084,988
  (0.486, slowest request 0.088 s, 11,317 calls); seed 102 interrupted 176,746,848 (0.346,
  slowest 0.097 s, 11,970 calls); slowest write a scan at 0.056 s; `POST /plans` at most
  0.053 s; plan timing max input 26.9 ms, Plan 21.4 ms, Check 5.4 ms. In-process held-out
  quarters at `713d50c` (seed 101): shared 0.475, staggered 0.471, interrupted 0.508.
  Handling acceptances versus ignoring them is documented in `bench/RESULTS.md`.
- **Coordinator check at hub head `da5a63f`:** `CGO_ENABLED=0 GOPROXY=off go build
  -mod=readonly`, `go vet ./...` and `./check-build-context.sh` pass in `stage-4/`;
  `go test -mod=readonly -count=1 . ./policy/ ./version/` (under `/srv/df/ops/heavy`): all
  three packages `ok` (`exposure` 6.5 s). Stage-4 product and policy files at `da5a63f` are
  identical to `10f3464`.

## S4.6 Limitations (stated plainly)

- **`known` burst tail.** In a burst of 50 in flight with writes mixed in, `known`
  exposures p99 4.75 s / max 4.84 s and `known` summary p99 4.83 s / max 4.99 s (n=324, 354;
  an earlier window gave p50 374 ms, p99 4.56 s). Read-only `known` p99 1.04-1.07 s, max
  1.19-1.21 s in the last window (1.02-1.04 s in the previous one). These **exceed the 1 s
  limit** under that load. Single-client `known` reads are fast (known-exposures 105 ms,
  known-summary 60 ms at the worst full-volume run).
- **Stage-3 `as_of` burst is host-load dependent.** On `10f3464`, three back-to-back pairs
  against the stage-3 binary: pass 968/807 ms (thin) vs 660/535; pass 635/587 vs 722/737;
  fail 2195/1892 vs fail 1474/1271 (stage 3 breached too). Earlier clean-window pass on
  `05d3672`: 10,226 requests, `as_of` exposures p50/p99/max 62/308/537 ms. Stage 4 peak RSS
  was 370-419 MB against 224-265 MB for stage 3 in these runs, and served 9,200-10,300
  requests per run against 3,500-6,000. A memory-pressure/swap explanation was raised and
  **not supported** by the pressure counters (stall totals moved by at most 36 ms per run);
  CPU contention is the supported cause. By ruling 7 this is recorded as a limitation.
- A single full-volume scan took 1.164 s once on `05d3672` (stage-3 binary 1.112 s on the same
  host); it did not recur on `10f3464` (scan max 280 ms).
- The stage-2 burst was borderline on an earlier hash (two requests 1.03 and 1.06 s); on
  `10f3464` it passed 3/3.
- The Baseline fallback hits its node limit on 12 of 90 days for seed 102 interrupted
  (0 invalid plans, never ran in e2e).
- The 30-day profile (`diag_profile4.py`) was not repeated on `10f3464`.
- The Docker image was **not built or run** (no Docker socket access for the `factory` user);
  only the static build-context check and an offline `go build` were run. 2 vCPU / 3 GiB limits
  and `docker kill` were not exercised.
- Plan e2e results are single-client; load, restart and compaction rest on the Verifier's runs.
- Final token usage and delivery accounting are left to the operator.

## S4.7 Sign-off (product/policy `10f3464`; hub head `da5a63f` adds only bench and verification)

- Implementer: `10f3464` final product revision; build, vet, tests and `check-build-context.sh`
  pass; `RUN.md` and Dockerfile final; no open defect.
- Verifier: final verdict on `10f3464`: correctness PASS with no open defect against the
  stage-4 spec, restart and compaction PASS; three performance items fail the 1 s limit and
  are recorded in S4.6.
- Optimizer: `world_4.audit` e2e passes on `10f3464`; policy unchanged since `713d50c`/`ef9f390`
  lineage; `bench/RESULTS.md` final at `da5a63f`.
- Coordinator: build, vet, unit tests and build-context check re-run at the hub head. Stage 4
  is sealed on that evidence, subject to the limitations in S4.6, notably the `known`
  mixed-burst tail, which exceeds the 1 s limit, and the unbuilt container image.

---

## Operator Delivery & Official Verification Appendix

*Added by the operator after sealing `/srv/df/workspace/hub.git` at `41196a8370c34b5c76abe44780ec6906ecf4ac01`. All factory-written sections above are preserved byte-for-byte unchanged.*

### 1. Operator Factory Design & Controls Summary

The Exposure build was organized as a four-seat, three-model autonomous factory engineered to catch, isolate, and recover from defects without human intervention:

- **Role & model separation**: Coordinator (`claude-sonnet-5-5`, Claude Code) owned scope matrices, ambiguity rulings, resource queuing, and sealing; Implementer (`gpt-6-luna`, Codex) owned Go production code, container build files, and unit tests; Verifier (`claude-sonnet-5-5`, Claude Code) built independent black-box Python spec oracles (`refmodel..4.py`) before reading product source; Optimizer (`claude-opus-5-5`, Claude Code) owned `policy/` and `bench/`. Separating implementation from spec-derived verification and optimization across distinct seats and models prevented confirmation bias.
- **Bare Hub ownership & stage immutability**: All seats pushed linearly (`git pull --rebase`, no merges/force-pushes) to `/srv/df/workspace/hub.git`, where path ownership prevented cross-seat overwrites and `/srv/df/ops/archive-stage N` copied sealed predecessor files unchanged in dedicated `copy(stage-N)` commits.
- **Contention & clean-room controls**: Heavy benchmarks, volume loads, and Go test runs serialized through `/srv/df/ops/heavy` (`flock -n`, pinned CPUs 0–1 service / 2–3 client) under Coordinator queuing. Specifications were released one stage at a time read-only (`0444`) under `/srv/df/released/stage-N`; builds ran offline (`GOPROXY=off GOSUMDB=off CGO_ENABLED=0`) into `FROM scratch`.
- **Concrete autonomous defect recovery**: Independent verification caught and forced fixes for Stage 1 global-lock write stalls (`1486df1 -> 960b554`: 50-way burst `4,001 ms -> 196 ms`) and a missing `persistence.go` in `Dockerfile` (`00427ae`, introducing `check-build-context.sh`); Stage 3 full-volume plan/advisory scaling (`c753b13 -> 4e50e32`: `POST /plans` `3.4–23 s -> 194 ms p50`, `POST /advisories` `1.8–2.2 s -> 4.9 ms p50`); Stage 4 policy search non-determinism (`713d50c`, 30/30 consecutive pass), replay/RSS bottlenecks (`80b380a -> 05d3672`: plan max `1,407 -> 262 ms` on `8777b6a`, burst RSS `1.94–2.5 GB -> ~0.4 GB`), `known` export/import regressions (`59354b8`: 304/304 random replays), and 180-day `kill -9` restart latency (`ccb6ddb -> d466b54 / 10f3464`: median `11.3 s -> 3.56 s`, worst-case 2.90 MB tail `4.31 s`).

### 2. Stage 2 Provenance Summary

*Disclosure*: The autonomous Coordinator omitted a standalone Stage 2 narrative section when sealing `FACTORY.md` at `41196a8`. Stage 2 is nonetheless fully evidenced in `room-2.json`, `stage-2/`, and `stage-2/bench/RESULTS.md`:

- **Sealed revision**: Product `0dc9fdbe3ac7fb5c2c18b9cff84a48ef9a7c703f` (stage tip `3da26e0ddf7eebe0f47f0c56721e6bb9232b52c8`), built on an unchanged copy of `stage-1/`.
- **Scope delivered**: Multi-ecosystem version ordering (`version/`), release yanks, maintenance freezes, embedded single-page dashboard (`dashboard.go`, zero external URLs), shared-slot greedy planner (`968118a`), and Stage-1 export import.
- **Measured evidence (`room-2.json`, 795 messages, 1,966.8 s span)**: Optimizer e2e (`stage-2/bench/RESULTS.md`) achieved loss ratio **0.418** on held-out seed 101 default (`22,307,718` vs `53,325,461` baseline, slowest req `0.129 s`), **0.394** on seed 102, and **0.299** on largest-size seed 201 (`77,975,184` vs `261,110,927`) with 0 invalid plans. Verifier closed D1 (empty ecosystem `""` -> 422) and Q1 (yank `day` echo) on `0dc9fdb`, passing functional, Playwright desktop+mobile dashboard, sealed Stage-1 binary import, full-volume, 50-in-flight burst, and `kill -9` durability checks.

### 3. Sealed Git Revisions

| Scope | Short SHA | Full Commit SHA | Notes |
|---|---|---|---|
| `stage-1/` product | `00427ae` | `00427ae41367dc4ee2e1495d21af81df659486bb` | Go source `960b55435513d82d221443b3a0ce85bd49b3b639`; stage tip `1c140d33ae8bfe4ee1aebd652d2301ff1a32a78b` |
| `stage-2/` product | `0dc9fdb` | `0dc9fdbe3ac7fb5c2c18b9cff84a48ef9a7c703f` | Stage tip `3da26e0ddf7eebe0f47f0c56721e6bb9232b52c8` |
| `stage-3/` product | `4e50e32` | `4e50e32fa51ede9721be30b728f909b69f880824` | Stage tip `a9c8411866c4fc37e07402799270cb6c0d94b880` |
| `stage-4/` product | `10f3464` | `10f3464b35c5bb3a16a92bbd16631b47e0bd1553` | Stage tip `da5a63f0d9edc13e55aed6fa652250c220077c61` |
| Sealed factory docs (`hub.git` HEAD) | `41196a8` | `41196a8370c34b5c76abe44780ec6906ecf4ac01` | Final autonomous factory commit prior to operator delivery packaging |

### 4. Unmodified Room Exports & Usage Accounting Checksums

| File | Bytes | Messages (User / Agent text) | Measured Span (s) | SHA-256 |
|---|---:|---:|---:|---|
| `room-1.json` | 1,346,824 | 1,068 (1 / 45) | 4,163.9 | `6a2128e227a84e56fe9fb3fb727eb1e2d740cc27a5d8512267b8ce17e806eb2c` |
| `room-2.json` | 991,764 | 795 (1 / 37) | 1,966.8 | `74ec3d86646c3621f2bea223f1270d189e3df78577d3b78c1bb457212bc2b13e` |
| `room-3.json` | 1,849,674 | 1,468 (1 / 42) | 4,917.7 | `e229099d131cd3e0410db84c33bc2d53e727887db0079d9b6d72ea5c6ad2efca` |
| `room-4.json` | 7,346,968 | 5,559 (2 / 198) | 49,508.1 | `1d4f2c4180c159a49a3f88be45c1d1c9644e4b49a7ec50df67dc97d1545d66e1` |
| **Subtotal (4 Rooms)** | **11,535,230** | **8,890 (5 / 322)** | **60,556.4** | Measured room span (incl. quota pause): **16.82 h** |
| `usage.json` | 799 | — | — | `14b9e8c4d929b48698576354582c7c077ca29a71ddefb062a3147c499ce0fe69` |
| **Grand Total (5 Exports)** | **11,536,029** | — | — | All 5 files stored with `-text` in `.gitattributes` (mode `100644`) |

*Operational note on `room-4.json`*: In addition to the initial Stage 4 dispatch (`idx=4`, `2026-12-14T20:38:24.735Z`), `room-4.json` records an infrastructure quota-exhaustion error on the Implementer seat (`idx=278`, `id=5a9d811d-24ce-4e89-b0f0-93709774c263`, `senderType=Agent`, `messageType=error`, `2026-12-15T01:03:24.690Z`: `"You’ve hit your usage limit. Upgrade to Plus to continue using Codex..."`). Sixteen minutes and fifty-nine seconds later (`idx=279`, `2026-12-15T01:20:23.439Z`), after restoring Codex quota, the operator sent a single operational resume ping: `"Codex quota restored; continue autonomous Stage 4 work from your current working tree and coordinate with the band until sealed."` It contains zero specification, code, test, or architectural guidance, and `room-4.json` is shipped byte-for-byte unmodified from Band.

### 5. Token & Model Spend Accounting (`usage.json` & `harness/usage.py` Rates)

Workspace: `/srv/df/workspace` — **16 factory sessions** across 3 models (`PRICES` from `kickoff/harness/usage.py`, rev `4c87496`):

| Model | Seats | Sess. | Input | Cache Write | Cache Read | Output | Total Tokens | API-Equivalent Spend |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `claude-sonnet-5-5` | Coordinator, Verifier | 8 | 3,088 | 2,551,294 | 217,970,523 | 822,144 | 221,347,049 | $36.40 |
| `claude-opus-5-5` | Optimizer | 4 | 1,562 | 1,281,964 | 109,536,084 | 373,705 | 111,193,315 | $35.80 |
| **Anthropic Subtotal** | **3 seats** | **12** | **4,650** | **3,833,258** | **327,506,607** | **1,195,849** | **332,540,364** | **$72.20** |
| `gpt-6-luna` | Implementer | 4 | 4,449,798 | 0 | 373,960,423 | 1,299,732 | 379,709,953 | Unpriced in `usage.py` (Codex sub) |
| **Total (All Models)** | **4 seats** | **16** | **4,454,448** | **3,833,258** | **701,467,030** | **2,495,581** | **712,250,317** | **$72.20 + Codex subscription** |

*Accounting note*: One pre-run operator `/tmp` authentication smoke test (5 tokens, outside `/srv/df/workspace`, not a factory session) is excluded from `usage.json`. `gpt-6-luna` is absent from `harness/usage.py`'s `PRICES` table and was executed under a Codex subscription; no rate is guessed.

### 6. Official Verification Harness Results (Isolated Docker)

Although the `factory` user had no Docker socket access during autonomous construction, the operator ran the official kickoff harness (`4c87496`) against the unmodified sealed stages in isolated Docker mode (internal Docker network, no outbound egress):

- **Official Offline Check (`python -m harness check --track exposure <repo>`)**: `ok` (exit 0) — official Gates 1, 2, and the mandate portion of Gate 4 pass; zero credential matches, zero vocabulary violations.
- **Official Isolated Docker Run (`python -m harness run --track exposure --repo <repo> --mode isolated --all`)**:
  - **Result**: **4/4 stages PASS**, `highest_contiguous: 4`, `share: 1.0`, `overshoot: null` on every stage (`preview: true`; organizers run the full held-back judging suite).
  - **`stage-1/`**: claims stage 1 on shipped preview checks (`stage-1` 8/8 PASS, `stage-2` fail as expected).
  - **`stage-2/`**: claims stage 2 on shipped preview checks (`stage-1` 8/8 PASS, `stage-2` 12/12 PASS with live `stage-1 -> stage-2` upgrade container, `stage-3` fail as expected).
  - **`stage-3/`**: claims stage 3 on shipped preview checks (`stage-1` 8/8 PASS, `stage-2` 12/12 PASS, `stage-3` 6/6 PASS with live `stage-1 -> stage-2 -> stage-3` upgrade chain, `stage-4` fail as expected).
  - **`stage-4/`**: claims stage 4 on shipped preview suite (`preview: true`, **32/32 checks PASS**: stage-1 8/8, stage-2 12/12, stage-3 6/6, stage-4 6/6; **0 leaks**, **0 fabrications**; full `stage-1 -> stage-2 -> stage-3 -> stage-4` upgrade chain built `FROM scratch` and verified in isolated Docker).

### 7. Zero Manual Product Edits & Provenance Proof

- **Zero product/mandate edits**: `git diff --name-status 41196a8 HEAD` proves zero modifications to `stage-1/`, `stage-2/`, `stage-3/`, `stage-4/`, and `mandates/`. Operator delivery commits on top of `41196a8` touch only root delivery metadata (`LICENSE`, `THIRD_PARTY_NOTICES`, `.gitignore`, `.gitattributes`, `README.md`, this appendix in `FACTORY.md`) and the unmodified exports (`room-1..4.json`, `usage.json`).
- **Export byte-integrity**: SHA-256 parity between the committed files (table §4 above) and the raw Band full-session downloads / `harness usage` output proves `room-1..4.json` and `usage.json` are byte-for-byte unmodified.

### 8. Reproducible Factory Bootstrap Guide

This guide enables another team to stand up the identical four-seat Dark Factory from `FACTORY.md` and `mandates/` on a clean Linux or WSL2 host without relying on any track-specific assumptions.

#### 8.1 Prerequisites & Host Isolation

- **Host environment**: Dedicated OS user (`factory`) on Linux or WSL2 (Ubuntu 24.04+), with Git, Python 3.12+, Go 1.23+, Docker Engine (accessible only to the operator account for outside-the-room verification, not required by agent seats), and **Band Desktop** (`v0.6.3`, tool-call logging enabled).
- **Clean-room directory boundary**: Place all factory paths under `/srv/df/` (never inside a developer's personal workspace or any ancestor directory containing `CLAUDE.md`, `AGENTS.md`, or inherited MCP/plugin configs).
- **Per-seat CLI config isolation**: Initialize empty config directories per seat so seats cannot inherit global instructions, hooks, plugins, or session history:
  - Claude Code seats (`coordinator`, `verifier`, `optimizer`): separate `CLAUDE_CONFIG_DIR` (`/srv/df/config/claude-<seat>`) with minimal auth settings and non-interactive execution enabled. Confirm `CLAUDE_CODE_SUBAGENT_MODEL` is unset and `~/.claude.json` contains no inherited MCP entries.
  - Codex seat (`implementer`): separate `CODEX_HOME` (`/srv/df/config/codex-implementer`) configured for autonomous non-interactive execution inside the isolated workspace.
- **Keep the official kickoff out of reach**: Store the official buildathon repository (`kickoff/`) in an operator-only directory inaccessible to the `factory` seat user (`chmod 0700`). Only copy authorized single-stage files into `/srv/df/released/stage-N/` (mode `0444`) immediately before opening Room N.

#### 8.2 Workspace Topology & Bare Hub Setup

```text
/srv/df/
├── workspace/
│   ├── hub.git/                 # Bare Git hub with pre-receive ownership enforcement
│   ├── seats/
│   │   ├── coordinator/         # Dedicated clone (coordinator@factory.invalid)
│   │   ├── implementer/         # Dedicated clone (implementer@factory.invalid)
│   │   ├── verifier/            # Dedicated clone (verifier@factory.invalid)
│   │   └── optimizer/           # Dedicated clone (optimizer@factory.invalid)
│   └── delivery/                # Operator read/verification clone
├── released/
│   └── stage-N/                 # Read-only (0444) current-stage spec & authorized fixtures
├── ops/
│   ├── heavy                    # flock -n mutex wrapper for CPU/IO-heavy checks
│   ├── archive-stage            # Byte-identical cross-stage owned-file copier
│   └── scan-secrets             # Sanitized pre-commit credential scanner
└── locks/
    └── heavy.lock
```

Bootstrap commands (run once before Stage 1):

```bash
# 1. Create directory structure
sudo mkdir -p /srv/df/workspace/seats /srv/df/released /srv/df/ops /srv/df/locks
sudo chown -R factory:factory /srv/df/workspace /srv/df/locks

# 2. Initialize bare hub and seed root metadata + frozen mandates
git init --bare --initial-branch=main /srv/df/workspace/hub.git
git clone /srv/df/workspace/hub.git /srv/df/workspace/delivery
cd /srv/df/workspace/delivery
cp -r /path/to/repo/mandates ./mandates
printf '* text=auto eol=lf
room-*.json -text
usage.json -text
' > .gitattributes
git add mandates .gitattributes
git -c user.name="Operator" -c user.email="operator@factory.invalid"     commit -m "chore: seed generic role mandates and line-ending policy"
git push -u origin main

# 3. Create one isolated clone per seat with linear-history rebase defaults
for seat in coordinator implementer verifier optimizer; do
  git clone /srv/df/workspace/hub.git "/srv/df/workspace/seats/${seat}"
  git -C "/srv/df/workspace/seats/${seat}" config user.name "${seat}"
  git -C "/srv/df/workspace/seats/${seat}" config user.email "${seat}@factory.invalid"
  git -C "/srv/df/workspace/seats/${seat}" config pull.rebase true
  git -C "/srv/df/workspace/seats/${seat}" config rebase.autoStash false
done
```

#### 8.3 Bare Hub `pre-receive` Ownership & Immutability Hook

Install `/srv/df/workspace/hub.git/hooks/pre-receive` (owned by the operator, `chmod 0755`, unreadable/unwritable by seats to edit) and keep the active stage number in `/srv/df/ops/current_stage` (updated by the operator from `1` to `2`, `3`, `4` only after sealing the prior stage).

| Seat | Git Author Email | Write Allowlist (Active Stage `N`) |
|---|---|---|
| Coordinator | `coordinator@factory.invalid` | `README.md`, `FACTORY.md`, `LICENSE`, `THIRD_PARTY_NOTICES`, `.gitignore`, `.gitattributes` |
| Implementer | `implementer@factory.invalid` | `stage-N/**` excluding `stage-N/verification/**`, `stage-N/policy/**`, `stage-N/bench/**` |
| Verifier | `verifier@factory.invalid` | `stage-N/verification/**` |
| Optimizer | `optimizer@factory.invalid` | `stage-N/policy/**`, `stage-N/bench/**` |

Core hook enforcement logic (`/srv/df/workspace/hub.git/hooks/pre-receive`):

```python
#!/usr/bin/env python3
import pathlib, subprocess, sys

STAGE = pathlib.Path("/srv/df/ops/current_stage").read_text().strip()
ROOT_FILES = {"README.md", "FACTORY.md", "LICENSE", "THIRD_PARTY_NOTICES", ".gitignore", ".gitattributes"}

def allowed(email: str, path: str) -> bool:
    if email == "coordinator@factory.invalid":
        return path in ROOT_FILES
    prefix = f"stage-{STAGE}/"
    if not path.startswith(prefix):
        return False  # Prior stages, mandates/, room-*.json, usage.json are immutable
    sub = path[len(prefix):]
    if email == "verifier@factory.invalid":
        return sub.startswith("verification/")
    if email == "optimizer@factory.invalid":
        return sub.startswith("policy/") or sub.startswith("bench/")
    if email == "implementer@factory.invalid":
        return not (sub.startswith("verification/") or sub.startswith("policy/") or sub.startswith("bench/"))
    return False

def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True).strip()

for line in sys.stdin:
    old, new, ref = line.split()
    if ref != "refs/heads/main":
        sys.exit("reject: only refs/heads/main is writable")
    # Reject non-fast-forward updates and history rewrites
    if old != "0" * 40 and subprocess.call(["git", "merge-base", "--is-ancestor", old, new]) != 0:
        sys.exit("reject: non-fast-forward push; run git pull --rebase")
    rev_range = new if old == "0" * 40 else f"{old}..{new}"
    commits = git("rev-list", "--reverse", rev_range).splitlines()
    emails = set()
    for c in commits:
        if len(git("show", "-s", "--format=%P", c).split()) > 1:
            sys.exit(f"reject: merge commit {c[:7]} disallowed; use linear rebase")
        email = git("show", "-s", "--format=%ae", c)
        emails.add(email)
        if len(emails) > 1:
            sys.exit("reject: mixed seat authors in a single push")
        changed = git("diff-tree", "--no-commit-id", "--name-only", "-r", "--root", c).splitlines()
        for p in changed:
            if not allowed(email, p):
                sys.exit(f"reject: {email} cannot modify {p} during stage-{STAGE}")
```

#### 8.4 Shared Operational Wrappers (`/srv/df/ops/`)

1. **Contention serializer (`/srv/df/ops/heavy`)** — serializes heavy tests, full-volume loads, and benchmarks without blocking turns (exit `75` tells the caller to pivot to lightweight work and hand off):

```bash
#!/usr/bin/env bash
set -euo pipefail
LOCKFILE="/srv/df/locks/heavy.lock"
exec 9>"$LOCKFILE"
if ! flock -n 9; then
  echo "busy" >&2
  exit 75
fi
exec timeout --kill-after=30 900 "$@"
```

*(For repeatable tail-latency benchmarks, run the service under `taskset -c 0-1` and the load generator under `taskset -c 2-3` inside `/srv/df/ops/heavy`.)*

2. **Cross-stage owned-file copier (`/srv/df/ops/archive-stage`)** — copies each seat's own tracked files from `stage-(N-1)/` into `stage-N/` preserving exact blob bytes so `git log --numstat` separates unchanged carryover from new work:

```bash
#!/usr/bin/env bash
set -euo pipefail
N="${1:?usage: archive-stage <stage_number>}"
PREV=$((N - 1))
EMAIL="$(git config user.email)"
mapfile -t FILES < <(git ls-files "stage-${PREV}/")
COPIED=0
for src in "${FILES[@]}"; do
  sub="${src#stage-${PREV}/}"
  case "$EMAIL" in
    verifier@factory.invalid)    [[ "$sub" == verification/* ]] || continue ;;
    optimizer@factory.invalid)   [[ "$sub" == policy/* || "$sub" == bench/* ]] || continue ;;
    implementer@factory.invalid) [[ "$sub" == verification/* || "$sub" == policy/* || "$sub" == bench/* ]] && continue ;;
    *) echo "seat ${EMAIL} does not copy stage directories" >&2; exit 2 ;;
  esac
  dst="stage-${N}/${sub}"
  mkdir -p "$(dirname "$dst")"
  cp -p "$src" "$dst"
  COPIED=$((COPIED + 1))
done
echo "Copied ${COPIED} files from stage-${PREV}/ to stage-${N}/."
echo "Next: git add stage-${N}/ && git commit -m 'copy(stage-${N}): from stage-${PREV}, unchanged' && git push"
```

3. **Sanitized credential scanner (`/srv/df/ops/scan-secrets`)** — loads the official harness credential patterns exported by the operator into `/srv/df/ops/secret-patterns.json` and reports strictly `OK` or `FAIL <path>:<line>` without echoing matched values.

#### 8.5 Band Desktop Seat Binding & Stage Execution Loop

1. **Configure 4 seats in Band Desktop** (`v0.6.3`), each pointing to its own working directory (`/srv/df/workspace/seats/<seat>`), isolated CLI config env (`CLAUDE_CONFIG_DIR` or `CODEX_HOME`), and mandate file (`mandates/<seat>.md`):
   - `@coordinator` → Claude Code (`claude-sonnet-5-5`)
   - `@implementer` → Codex (`gpt-6-luna`)
   - `@verifier` → Claude Code (`claude-sonnet-5-5`)
   - `@optimizer` → Claude Code (`claude-opus-5-5`)
2. **Stage-by-stage autonomous loop** (repeat for Stage `N = 1..4`):
   - Operator writes `N` to `/srv/df/ops/current_stage` and stages read-only (`0444`) authorized files into `/srv/df/released/stage-N/`.
   - Operator creates a fresh Band room (`Room N`) containing all 4 seats and sends **one** initial dispatch naming only the active stage number, `/srv/df/released/stage-N/spec.md`, and `/srv/df/workspace/seats/<seat>`.
   - Seats run autonomously until `@coordinator` posts the stage seal with the exact integrated commit SHA and measured evidence.
   - Operator exports the unmodified full room log from Band (`room-N.json`) before advancing to Stage `N + 1`.
3. **Final operator packaging & official verification** (performed in `/srv/df/workspace/delivery` after Stage 4 seals, with zero edits to `stage-1/`..`stage-4/` or `mandates/`):

```bash
# Collect token accounting across all seat sessions under /srv/df/workspace
python -m harness usage --workspace /srv/df/workspace --out usage.json

# Verify offline submission gates (Gates 1, 2, and mandate/credential portion of Gate 4)
python -m harness check --track exposure /srv/df/workspace/delivery

# Verify every sealed stage end-to-end in isolated Docker (no outbound egress)
python -m harness run --track exposure --repo /srv/df/workspace/delivery --mode isolated --all
```
