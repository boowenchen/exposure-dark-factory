# Run Stage 3

From the `stage-3/` directory, build and start the service with:

```sh
docker build -t exposure-stage-3 . && docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage-3
```

The service listens on the port in `PORT`. Persistent state is stored in `DATA_DIR`, which
defaults to `/data`; mount a persistent volume there. Check readiness with `GET /health`.

For a local binary run, set `DATA_DIR` to a writable directory and `PORT` to the desired
port, for example: `DATA_DIR=./data PORT=8080 go run .`.

To verify that the Go package builds from the files copied by the Dockerfile, run
`./check-build-context.sh` from this directory.
