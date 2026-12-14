FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY main.go ./
COPY policy/ ./policy/
RUN GOPROXY=off GOSUMDB=off CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/exposure .

FROM scratch
COPY --from=build /out/exposure /exposure
ENV PORT=8080
ENV DATA_DIR=/data
EXPOSE 8080
VOLUME ["/data"]
ENTRYPOINT ["/exposure"]
