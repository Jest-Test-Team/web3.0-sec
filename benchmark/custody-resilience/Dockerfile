# custody-chaos runner with PKCS#11 (SoftHSM2) support. Build from the repository root:
#   docker build -f benchmark/custody-resilience/Dockerfile -t custody-chaos .
FROM golang:1.27.1-bookworm AS build
WORKDIR /src
COPY go.work go.work.sum* ./
COPY go ./go
COPY services ./services
COPY agents ./agents
RUN --mount=type=cache,target=/root/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=1 go build -trimpath -tags pkcs11 -ldflags="-s -w" -o /out/custody-chaos ./go/custody-chaos/cmd/custody-chaos

FROM debian:bookworm-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends softhsm2 ca-certificates \
    && rm -rf /var/lib/apt/lists/* && useradd -u 10001 -m chaos && mkdir -p /report && chown chaos /report
USER chaos
ENV SOFTHSM2_CONF=/home/chaos/softhsm2.conf
# Lab-only token; the PINs are test values, not secrets.
RUN mkdir /home/chaos/tokens && printf 'directories.tokendir = /home/chaos/tokens\nobjectstore.backend = file\n' > "$SOFTHSM2_CONF" \
    && softhsm2-util --init-token --free --label custody-lab --pin 1234 --so-pin 5678 >/dev/null
ENV CEG_CHAOS_HSM_PIN=1234
COPY --from=build /out/custody-chaos /usr/local/bin/custody-chaos
COPY benchmark/custody-resilience/scenarios /scenarios
COPY benchmark/custody-resilience/lab /lab
ENTRYPOINT ["custody-chaos"]
CMD ["run", "-out", "/report", "/scenarios", "/lab"]
