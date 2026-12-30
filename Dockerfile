# The build stage runs on the native build platform and cross-compiles for the target,
# so multi-arch builds do not run the Go compiler under QEMU emulation.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine3.24 AS build
WORKDIR /src

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    set -eux; \
    export CGO_ENABLED=0; \
    export GOOS=${TARGETOS:-linux}; \
    if [ -n "${TARGETARCH:-}" ]; then export GOARCH="${TARGETARCH}"; fi; \
    go build -trimpath -ldflags="-s -w -X goup/internal/version.Version=${VERSION}" -o /out/goup ./cmd/goup; \
    go build -trimpath -ldflags="-s -w -X goup/internal/version.Version=${VERSION}" -o /out/remote-node ./cmd/remote-node

FROM alpine:3.24
RUN apk add --no-cache ca-certificates libcap-utils \
    && addgroup -S goup \
    && adduser -S -G goup goup \
    && mkdir -p /data \
    && chown -R goup:goup /data
WORKDIR /app
COPY --from=build /out/goup /usr/local/bin/goup
COPY --from=build /out/remote-node /usr/local/bin/remote-node
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN setcap cap_net_raw=+ep /usr/local/bin/goup \
    && setcap cap_net_raw=+ep /usr/local/bin/remote-node
RUN chmod +x /usr/local/bin/entrypoint.sh
USER goup
EXPOSE 8080
VOLUME ["/data"]
ENV GOUP_ADDR=:8080 \
    GOUP_DATA_DIR=/data \
    GOUP_BASE_URL=http://localhost:8080 \
    GOUP_MODE=server \
    GOUP_AUTH_MODE=disabled
# Longer start-period covers first-boot schema backfills on existing /data volumes.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 CMD if [ "$GOUP_MODE" = "remote-node" ]; then pidof remote-node >/dev/null; else port=${GOUP_ADDR##*:}; [ -n "$port" ] || port=8080; if [ -n "$GOUP_TLS_CERT_FILE" ]; then wget -qO- --no-check-certificate "https://127.0.0.1:$port/healthz" || exit 1; else wget -qO- "http://127.0.0.1:$port/healthz" || exit 1; fi; fi
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
