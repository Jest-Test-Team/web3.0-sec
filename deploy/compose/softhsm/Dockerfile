FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends softhsm2 opensc && rm -rf /var/lib/apt/lists/*
# dev-only token; PINs are test values
RUN softhsm2-util --init-token --free --label ceg-dev --pin 1234 --so-pin 5678
CMD ["sleep", "infinity"]
