# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS base-builder

WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .

# Build hvaultd natively on $BUILDPLATFORM using Go's built-in cross-compiler (no QEMU needed).
FROM --platform=$BUILDPLATFORM base-builder AS server-builder
ARG TARGETOS
ARG TARGETARCH
ARG HVAULT_VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS:-$(go env GOOS)} GOARCH=${TARGETARCH:-$(go env GOARCH)} \
    go build -trimpath -ldflags="-s -w -X github.com/hvault/hvault/internal/version.Version=${HVAULT_VERSION}" \
    -o /out/hvaultd ./cmd/hvaultd

# Prebuild cross-platform hvault CLI binaries once on $BUILDPLATFORM (shared across target image arches) in parallel.
FROM --platform=$BUILDPLATFORM base-builder AS cli-builder
ARG HVAULT_VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    mkdir -p /out/bin && \
    pids="" && \
    for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do \
      ( \
        os="${target%/*}"; \
        arch="${target#*/}"; \
        ext=""; \
        if [ "$os" = "windows" ]; then ext=".exe"; fi; \
        CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
          go build -trimpath -ldflags="-s -w -X github.com/hvault/hvault/internal/version.Version=${HVAULT_VERSION}" \
          -o "/out/bin/hvault-${os}-${arch}${ext}" ./cmd/hvault \
      ) & \
      pids="$pids $!"; \
    done && \
    for pid in $pids; do wait "$pid" || exit 1; done

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata wget \
    && addgroup -S hvault \
    && adduser -S -G hvault hvault \
    && mkdir -p /data/files /opt/hvault/bin \
    && chown -R hvault:hvault /data /opt/hvault

COPY --from=server-builder /out/hvaultd /usr/local/bin/hvaultd
COPY --from=cli-builder /out/bin/ /opt/hvault/bin/

ENV HVAULT_ADDR=":8080" \
    HVAULT_DB="/data/hvault.db" \
    HVAULT_DATA_DIR="/data/files" \
    HVAULT_BIN_DIR="/opt/hvault/bin"

USER hvault
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/hvaultd"]
