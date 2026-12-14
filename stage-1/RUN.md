# Run Stage 1

From the `stage-1/` directory, build and start the service with:

```sh
docker build -t exposure-stage-1 . && docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage-1
```

The service listens on the port in `PORT`. Check readiness with `GET /health`.
