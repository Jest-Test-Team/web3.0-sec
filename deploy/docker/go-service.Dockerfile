# Builds any Go command in the workspace: docker build --build-arg CMD=./go/intel-sdk/cmd/intel-mock -f deploy/docker/go-service.Dockerfile .
# BUILD_IMAGE and RUNTIME_IMAGE can be overridden (for example with digest-pinned references, or the
# distroless :debug-nonroot variant whose busybox lets compose run a healthcheck).
ARG BUILD_IMAGE=golang:1.27-alpine
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot
FROM ${BUILD_IMAGE} AS build
WORKDIR /src
COPY go.work go.work.sum* ./
COPY go ./go
COPY services ./services
COPY agents ./agents
ARG CMD
RUN --mount=type=cache,target=/root/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/app ${CMD}

FROM ${RUNTIME_IMAGE}
COPY --from=build /out/app /app
USER nonroot
ENTRYPOINT ["/app"]
