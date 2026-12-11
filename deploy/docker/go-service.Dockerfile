# Builds any Go command in the workspace: docker build --build-arg CMD=./go/intel-sdk/cmd/intel-mock -f deploy/docker/go-service.Dockerfile .
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.work go.work.sum* ./
COPY go ./go
COPY services ./services
COPY agents ./agents
ARG CMD
RUN --mount=type=cache,target=/root/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/app ${CMD}

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/app /app
USER nonroot
ENTRYPOINT ["/app"]
