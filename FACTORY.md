# FACTORY.md — Exposure (Stages 1-3)

The Stage 3 record is in the last section ("Stage 3"); sections 1-6 are the unchanged Stage 1 record.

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
