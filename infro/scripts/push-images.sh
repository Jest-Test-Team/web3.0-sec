#!/usr/bin/env bash
# Builds every platform image from this checkout and pushes it to REGISTRY with TAG.
# usage: infro/scripts/push-images.sh REGISTRY [TAG]
#   e.g. infro/scripts/push-images.sh 123456789012.dkr.ecr.eu-west-1.amazonaws.com/ceg 0.1.2
# Logs in to ECR automatically when REGISTRY is an ECR registry (needs the AWS CLI).
set -euo pipefail
registry=${1:?usage: push-images.sh REGISTRY [TAG]}
tag=${2:-0.1.2}
mcp_version=${CEG_MCP_VERSION:-0.1.2}
repo=$(cd "$(dirname "$0")/../.." && pwd)
platform=${CEG_PLATFORM:-linux/arm64}   # match the node architecture (the AWS root uses Graviton)

if [[ $registry =~ ^([0-9]+)\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com ]]; then
  aws ecr get-login-password --region "${BASH_REMATCH[2]}" | docker login --username AWS --password-stdin "${registry%%/*}"
fi

build() { # name dockerfile context [build-args...]
  local name=$1 file=$2 ctx=$3; shift 3
  echo "==> $registry/$name:$tag"
  docker buildx build --platform "$platform" --provenance=true --sbom=true --push \
    -f "$file" -t "$registry/$name:$tag" "$@" "$ctx"
}
go_image() { build "$1" "$repo/infro/docker/go.Dockerfile" "$repo" --build-arg "CMD=$2" --build-arg "VERSION=$tag"; }

go_image intel-api            ./go/intel-sdk/cmd/intel-mock
go_image temporal-intel       ./services/temporal-intel/cmd/temporal-intel
go_image stablecoin-risk      ./services/stablecoin-risk/cmd/stablecoin-risk
go_image travelrule           ./go/travelrule/cmd/travelrule
go_image payment-gateway      ./services/payment-gateway/cmd/payment-gateway
go_image runtime-attestation  ./agents/runtime-attestation/cmd/runtime-attestation
go_image intel-collector      ./go/intel-collector/cmd/intel-collector
go_image siem-connector       ./agents/siem-connector/cmd/siem-connector
go_image crosschain-monitor   ./agents/crosschain-monitor/cmd/crosschain-monitor
build ceg "$repo/infro/docker/ceg.Dockerfile" "$repo" --build-arg "VERSION=$tag"
build intel-mcp "$repo/infro/docker/node-mcp.Dockerfile" "$repo/infro/docker" --build-arg PACKAGE=crypto-intel-mcp --build-arg "VERSION=$mcp_version"
build investigation-mcp "$repo/infro/docker/node-mcp.Dockerfile" "$repo/infro/docker" --build-arg PACKAGE=crypto-investigation-mcp --build-arg "VERSION=$mcp_version"
echo "pushed 12 images to $registry with tag $tag"
