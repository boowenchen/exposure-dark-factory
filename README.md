# Exposure factory

Autonomous multi-agent build of **Exposure**, a backend that tracks which software an
organization's deployments run, which published advisories that software is exposed to, and
which upgrades to make each day within the maintenance slots available.

- `mandates/` — frozen role mandates (do not edit).
- `stage-1/` — Stage 1 deliverable: HTTP service (Go, standard library only), `Dockerfile`,
  `RUN.md`, plan policy (`policy/`), benchmark harness (`bench/`) and an independent black-box
  verification suite (`verification/`).
- `FACTORY.md` — how the team worked, actual configuration, incidents, limitations and
  measured results.

## Run Stage 1

```sh
cd stage-1
docker build -t exposure-stage-1 . && docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage-1
```

Local binary (no Docker): `cd stage-1 && DATA_DIR=./data PORT=8080 go run .`
Readiness: `GET /health`. See `stage-1/RUN.md`.

## Verify

```sh
cd stage-1 && go vet ./... && go test . ./policy/
# start the service, then:
EXPOSURE_URL=http://127.0.0.1:8080 python -m pytest verification   # see verification/README.md
```
