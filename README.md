# Exposure Factory

- **Team:** Boowen Solo Lab (Boowen Chen)
- **Track:** Exposure
- **Autonomous Delivery:** 4/4 stages sealed in isolated Docker (`highest_contiguous: 4`, `32/32` shipped preview checks PASS, `0` manual edits to `stage-1/`..`stage-4/` or `mandates/`); 4 Band rooms (`8,890` raw records, `322` agent messages, `60,556.4 s` total measured room span including one 16m59s quota pause).

Autonomous multi-agent build of **Exposure**, a backend service that tracks which software an
organization's deployments run, which published advisories that software is exposed to, and
which upgrades to make each day within available maintenance slots.

## How to Read This Repository

| Start Here | What It Proves |
|---|---|
| [`mandates/`](mandates/) | Generic, track-agnostic role mandates for all 4 seats (`coordinator.md`, `implementer.md`, `verifier.md`, `optimizer.md`) |
| [`FACTORY.md` — Autonomous Records](FACTORY.md#stage-1) | Factory-authored Stage 1 / Stage 3 / Stage 4 architecture, rulings, defect recoveries, measured results, and plain limitations (preserved byte-for-byte) |
| [`FACTORY.md` — Operator Appendix (§§1–7)](FACTORY.md#operator-delivery--official-verification-appendix) | Stage 2 provenance, sealed commit table, room/usage SHA-256 checksums, token & spend accounting (`usage.json`), isolated Docker harness results, and zero-manual-edit proof |
| [`FACTORY.md` — §8 Reproducible Factory Bootstrap Guide](FACTORY.md#8-reproducible-factory-bootstrap-guide) | Step-by-step instructions and reference scripts to stand up the identical 4-seat Dark Factory from scratch on a clean host |
| `room-1.json` .. `room-4.json` & `usage.json` | Unmodified Band full-session exports and 16-session / 3-model token accounting |
| `stage-1/` .. `stage-4/` | Sealed, independently buildable Go services (`FROM scratch`, `CGO_ENABLED=0`, `GOPROXY=off`) with `RUN.md`, `policy/`, `bench/`, and black-box `verification/` |

## Repository Contents

- `mandates/` — frozen role mandates (Coordinator, Implementer, Verifier, Optimizer).
- `stage-1/` — Stage 1 deliverable: Go HTTP service (standard library only, `FROM scratch`), `Dockerfile`, `RUN.md`, plan policy (`policy/`), benchmark harness (`bench/`), and independent black-box verification suite (`verification/`) (sealed, unchanged).
- `stage-2/` — Stage 2 deliverable: ecosystems and version ordering, yanks, freezes, dashboard, and stage-1 export import (sealed, unchanged).
- `stage-3/` — Stage 3 deliverable: dependencies (`requires`, `via`), requirement-aware plan rules and policy, `as_of` historical reads, and stage-2 export import (sealed, unchanged).
- `stage-4/` — Stage 4 deliverable: advisory amendments and withdrawals, late scans and exploit flags (`since`), `known` historical views, accepted risk, stage-3 export import, and background WAL compaction (sealed, unchanged).
- `room-1.json`, `room-2.json`, `room-3.json`, `room-4.json` — unmodified Band full-session exports for Stages 1–4.
- `usage.json` — token and session accounting across the 16 factory sessions (3 models).
- `FACTORY.md` — autonomous factory record, configuration, incidents, measured results, limitations, and operator verification appendix.
- `LICENSE` — MIT License.
- `THIRD_PARTY_NOTICES` — third-party runtime and verification dependency notices.

## Official Verification Summary

Verified against the official Exposure kickoff harness (`4c87496`) in `--mode isolated` (internal Docker network, no outbound egress) with zero manual edits to `stage-1/`..`stage-4/`, `mandates/`, or room exports:

- Official offline check (`harness check --track exposure`): **PASS** (`ok`, exit 0 — official Gates 1, 2, and mandate part of Gate 4).
- Official isolated Docker run (`harness run --track exposure --mode isolated --all`): **4/4 stages PASS** (`highest_contiguous: 4`, `share: 1.0`, `overshoot: null`).
- `stage-4/` shipped preview suite (`preview: true`): **32/32 checks PASS** (`stage-1` 8/8, `stage-2` 12/12, `stage-3` 6/6, `stage-4` 6/6), **0 leaks**, **0 fabrications**, full `stage-1 -> stage-2 -> stage-3 -> stage-4` upgrade chain verified in isolated Docker. *(Organizers run the full held-back judging suite.)*

## Run (Stage 4; `stage-1/`..`stage-3/` use the same commands)

```sh
cd stage-4
docker build -t exposure-stage-4 . && docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage-4
```

Local binary (no Docker): `cd stage-4 && DATA_DIR=./data PORT=8080 go run .`
Readiness: `GET /health`. See `stage-4/RUN.md`.

## Verify

```sh
cd stage-4 && go vet ./... && go test . ./policy/ ./version/
# start the service, then:
EXPOSURE_URL=http://127.0.0.1:8080 python -m pytest verification   # see verification/README.md
```
