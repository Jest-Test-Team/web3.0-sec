FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends swtpm swtpm-tools && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /tpm && swtpm_setup --tpm2 --tpmstate /tpm --create-ek-cert --create-platform-cert --overwrite || true
CMD ["swtpm", "socket", "--tpm2", "--tpmstate", "dir=/tpm", "--server", "type=tcp,port=2321,bindaddr=0.0.0.0", "--ctrl", "type=tcp,port=2322,bindaddr=0.0.0.0", "--flags", "not-need-init,startup-clear"]
