# syntax=docker/dockerfile:1.7
# An MCP server from its published npm package, served over Streamable HTTP:
#
#   docker build -f infro/docker/node-mcp.Dockerfile --build-arg PACKAGE=crypto-intel-mcp -t ceg/intel-mcp:dev infro/docker
#   docker build -f infro/docker/node-mcp.Dockerfile --build-arg PACKAGE=crypto-investigation-mcp -t ceg/investigation-mcp:dev infro/docker
#
# PACKAGE: crypto-intel-mcp (E2) or crypto-investigation-mcp (H5). VERSION pins the release.
# Install scripts are disabled; the image runs as uid 65532 (no home, no shell login).
ARG NODE_IMAGE=node:24-alpine

FROM ${NODE_IMAGE} AS install
ARG PACKAGE=crypto-intel-mcp
ARG VERSION=0.1.2
WORKDIR /app
RUN npm init -y >/dev/null \
 && npm install --omit=dev --no-audit --no-fund --ignore-scripts "@jef-ai/${PACKAGE}@${VERSION}" \
 && ln -s "node_modules/@jef-ai/${PACKAGE}/dist/bin/cli.js" server.js \
 && npm cache clean --force

FROM ${NODE_IMAGE}
ARG PACKAGE=crypto-intel-mcp
ARG VERSION=0.1.2
LABEL org.opencontainers.image.source="https://github.com/Jest-Test-Team/web3.0-sec" \
      org.opencontainers.image.title="${PACKAGE}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="Apache-2.0"
ENV NODE_ENV=production
WORKDIR /app
COPY --from=install --chown=root:root /app /app
RUN mkdir -p /data && chown 65532:65532 /data
USER 65532:65532
ENTRYPOINT ["node", "/app/server.js"]
