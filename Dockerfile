# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Build hvaultd for the container target architecture (works with both native docker build and multi-arch buildx).
ARG TARGETOS
ARG TARGETARCH
ARG HVAULT_VERSION=dev
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-$(go env GOOS)} GOARCH=${TARGETARCH:-$(go env GOARCH)} \
    go build -trimpath -ldflags="-s -w -X github.com/hvault/hvault/internal/version.Version=${HVAULT_VERSION}" -o /out/hvaultd ./cmd/hvaultd

# Prebuild cross-platform hvault CLI binaries for /downloads/hvault/{goos}/{goarch}.
RUN mkdir -p /out/bin \
    && for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do \
         os="${target%/*}"; \
         arch="${target#*/}"; \
         ext=""; \
         if [ "$os" = "windows" ]; then ext=".exe"; fi; \
         CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
           go build -trimpath -ldflags="-s -w -X github.com/hvault/hvault/internal/version.Version=${HVAULT_VERSION}" -o "/out/bin/hvault-${os}-${arch}${ext}" ./cmd/hvault; \
       done

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata wget \
    && addgroup -S hvault \
    && adduser -S -G hvault hvault \
    && mkdir -p /data/files /opt/hvault/bin \
    && chown -R hvault:hvault /data /opt/hvault

COPY --from=builder /out/hvaultd /usr/local/bin/hvaultd
COPY --from=builder /out/bin/ /opt/hvault/bin/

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
