# syntax=docker/dockerfile:1.7
# Builds any Go command of the ChainEvidence Guard workspace into a static, distroless, non-root image.
#
#   docker build -f infro/docker/go.Dockerfile --build-arg CMD=./services/temporal-intel/cmd/temporal-intel \
#     -t ceg/temporal-intel:dev .
#
# The build context is the repository root. WASM modules are committed, so no Rust toolchain is needed.
# Pin BUILD_IMAGE / RUNTIME_IMAGE to digests in production (see infro/README.md).
ARG BUILD_IMAGE=golang:1.27-alpine
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot

FROM ${BUILD_IMAGE} AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
COPY go.work go.work.sum* ./
COPY go ./go
COPY services ./services
COPY agents ./agents
ARG CMD
ARG VERSION=dev
RUN test -n "${CMD}" || (echo "set --build-arg CMD=./path/to/cmd" && exit 1)
RUN --mount=type=cache,target=/root/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -ldflags="-s -w -X main.version=${VERSION}" -o /out/app ${CMD}
# Writable data directory for the runtime user (distroless has no shell to create it later).
RUN mkdir -p /out/data

FROM ${RUNTIME_IMAGE}
ARG CMD
ARG VERSION=dev
LABEL org.opencontainers.image.source="https://github.com/Jest-Test-Team/web3.0-sec" \
      org.opencontainers.image.title="ceg ${CMD}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/app /app
COPY --from=build --chown=65532:65532 /out/data /data
# 65532 = distroless "nonroot"; numeric so Kubernetes runAsNonRoot can verify it.
USER 65532:65532
ENTRYPOINT ["/app"]
