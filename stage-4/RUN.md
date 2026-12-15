# Run Stage 4

From the `stage-4/` directory, build and start the service with:

```sh
docker build -t exposure-stage-4 . && docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage-4
```

The service listens on the port in `PORT`. Persistent state is stored in `DATA_DIR`, which
defaults to `/data`; mount a persistent volume there. Check readiness with `GET /health`.

For a local binary run, set `DATA_DIR` to a writable directory and `PORT` to the desired
port, for example: `DATA_DIR=./data PORT=8080 go run .`.

Runtime environment variables:

- `PORT` selects the HTTP listen port (default `8080`).
- `DATA_DIR` selects the durable state directory (default `/data`).
- `PLAN_TIMING=1` enables per-request plan input, policy `Plan`, `Check`, and `Baseline`
  timing logs for profiling. Leave it unset for normal operation.
- `WRITE_TIMING=1` logs startup snapshot read/decode, history index rebuild, WAL replay
  record/byte counts and durations, and time until the health listener is ready. It also
  enables request and compaction timing diagnostics; leave it unset for normal operation.
- `REPLAY_TIMING=1` enables the WAL replay phase log independently of `WRITE_TIMING`.
- `WAL_COMPACT_BYTES` sets the WAL size threshold for background snapshot compaction
  (default 3,145,728 bytes / 3 MiB).
- `WAL_COMPACT_OPS` sets the number of records since the last snapshot that triggers
  background compaction (default 8,192).
- `WAL_COMPACT_MIN_INTERVAL` sets the minimum time between background compactions
  (default `20s`; set to `0s` to disable rate limiting).

WAL records are synced before a write is acknowledged. Threshold-triggered compaction
captures a committed state, durably installs its snapshot, then atomically replaces the
WAL with any records accepted after that snapshot. The compaction work runs outside the
write request path. The two threshold variables can be lowered in tests to exercise the
snapshot and WAL replacement path; invalid or non-positive values prevent startup.

The process also applies an internal 1.5 GiB Go memory limit and a 50% GC target; these
are not environment-configurable. `POLICY_VOLUME` and `POLICY_VOLUME_DAYS` are opt-in
test settings for the policy volume test, not service runtime settings.

Plan policy calls are synchronous. The service keeps the `Plan` result when `Check` passes or
returns `policy.ErrUndecided`; it uses `Baseline` only if `Check` reports a real rule violation.
There is no service-side cancellation deadline, so request latency depends on the policy's own
work bounds.

To verify that the Go package builds from the files copied by the Dockerfile, run
`./check-build-context.sh` from this directory.

## Stage 4 API additions

- Feed: `POST /advisories/{id}/amendments`, `POST /advisories/{id}/withdrawal`, and
  `POST /advisories/{id}/exploited`. Exploit flags may include `since`.
- Scanner: `POST /deployments/{id}/scans` accepts scans up to 14 days behind the highest
  accepted day.
- Operations: `POST /deployments/{id}/changes` updates criticality and/or maintenance
  windows; `POST /acceptances` records accepted risk.
- Reads: `GET /exposures` and `GET /summary` accept `as_of`, and accept `known` together
  with `as_of` to read the service's earlier view. Deployment reads accept `as_of`.
- Test import/export: `POST /_test/import` accepts stage-3 and stage-4 documents;
  `GET /_test/export` includes the ordered stage-4 history.

Stage-4 amendments, withdrawals, exploit flags, scans, deployment changes, acceptances,
plans, and idempotency responses are stored durably and included in the stage-4 export.

For local checks, run:

```sh
CGO_ENABLED=0 GOPROXY=off go build -mod=readonly ./...
go test -count=1 . ./policy/ ./version/
go vet ./...
./check-build-context.sh
```
