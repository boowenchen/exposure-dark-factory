# Run Stage 4

From the `stage-4/` directory, build and start the service with:

```sh
docker build -t exposure-stage-4 . && docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage-4
```

The service listens on the port in `PORT`. Persistent state is stored in `DATA_DIR`, which
defaults to `/data`; mount a persistent volume there. Check readiness with `GET /health`.

For a local binary run, set `DATA_DIR` to a writable directory and `PORT` to the desired
port, for example: `DATA_DIR=./data PORT=8080 go run .`.

Plan policy calls are synchronous. The service keeps the `Plan` result when `Check` passes or
returns `policy.ErrUndecided`; it uses `Baseline` only if `Check` reports a real rule violation.
There is no service-side cancellation deadline, so request latency depends on the policy's own
work bounds.

To verify that the Go package builds from the files copied by the Dockerfile, run
`./check-build-context.sh` from this directory.

The service accepts stage-3 export documents through `POST /_test/import`. Stage-4
amendments, withdrawals, scans, acceptances, and idempotency responses are included in its
durable state and export.
