# FACTORY.md — Stage 1 (Exposure)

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
