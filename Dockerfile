# Builder runs natively and cross-compiles; under QEMU the arm64 Go build is very slow.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine3.24 AS builder
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -o /out/geoip-server .

FROM alpine:3.25 AS base
RUN adduser -D -u 1000 -h /app geoip && mkdir -p /app/data && chown -R geoip: /app
COPY --from=builder /out/geoip-server /usr/local/bin/geoip-server
USER geoip
WORKDIR /app
EXPOSE 80 443
ENV LOG_LEVEL=info \
    HTTP_PORT=80 \
    HTTPS_PORT=443 \
    DB_PATH=/app/data
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -q --spider http://localhost:$HTTP_PORT/health || exit 1
ENTRYPOINT ["geoip-server"]
