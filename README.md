# Exposure factory

Autonomous multi-agent build of **Exposure**, a backend that tracks which software an
organization's deployments run, which published advisories that software is exposed to, and
which upgrades to make each day within the maintenance slots available.

- `mandates/` — frozen role mandates (do not edit).
- `stage-1/` — Stage 1 deliverable: HTTP service (Go, standard library only), `Dockerfile`,
  `RUN.md`, plan policy (`policy/`), benchmark harness (`bench/`) and an independent black-box
  verification suite (`verification/`).
- `stage-2/` — Stage 2 deliverable (ecosystems and version ordering, yanks, freezes, dashboard); sealed, unchanged.
- `stage-3/` — Stage 3 deliverable: dependencies (`requires`, `via`), requirement-aware plan rules
  and policy, `as_of` reads of the past, stage-2 export import; same layout (`Dockerfile`,
  `RUN.md`, `policy/`, `bench/`, `verification/`).
- `stage-4/` — Stage 4 deliverable: amendments, withdrawals, late scans and exploit flags,
  `known` views of the past, accepted risk, stage-3 export import, background WAL compaction;
  same layout (`Dockerfile`, `RUN.md`, `policy/`, `bench/`, `verification/`).
- `FACTORY.md` — how the team worked, actual configuration, incidents, limitations and
  measured results.

## Run (current stage: `stage-4/`; use `stage-1/`..`stage-3/` the same way)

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
