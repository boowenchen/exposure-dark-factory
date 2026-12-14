FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/exposure .

FROM scratch
COPY --from=build /out/exposure /exposure
ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["/exposure"]
