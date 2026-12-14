# syntax=docker/dockerfile:1.7
# The `ceg` CLI as an image, for Kubernetes Jobs/CronJobs (custody chaos, risk differential tests,
# supply chain scans in CI) and ad-hoc runs:
#
#   docker build -f infro/docker/ceg.Dockerfile -t ceg/ceg:dev .
#   docker run --rm -v "$PWD:/work" -w /work ceg/ceg:dev supplychain scan -format text .
#
# `ceg mcp` and `ceg n8n` need Node.js and are not usable in this image (use node-mcp.Dockerfile).
ARG BUILD_IMAGE=golang:1.27-alpine
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot

FROM ${BUILD_IMAGE} AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
COPY go.work go.work.sum* ./
COPY go ./go
COPY services ./services
COPY agents ./agents
ARG VERSION=dev
RUN --mount=type=cache,target=/root/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -ldflags="-s -w -X main.version=${VERSION}" -o /out/ceg ./go/ceg

FROM ${RUNTIME_IMAGE}
ARG VERSION=dev
LABEL org.opencontainers.image.source="https://github.com/Jest-Test-Team/web3.0-sec" \
      org.opencontainers.image.title="ceg" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/ceg /usr/local/bin/ceg
# Inputs for the scheduled jobs: custody chaos scenarios (N3) and a sample address set (N10).
COPY benchmark/custody-resilience/scenarios /usr/share/ceg/chaos-scenarios
COPY go/risk-diff/examples /usr/share/ceg/riskdiff
USER 65532:65532
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/ceg"]
CMD ["modules"]
