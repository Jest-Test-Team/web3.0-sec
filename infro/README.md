**English** | [繁體中文](README.zh-TW.md)

# Self-hosting ChainEvidence Guard

This folder holds everything needed to run the platform on your own infrastructure:

| Path | What | Use it for |
|---|---|---|
| [`docker/`](docker) | Dockerfiles: `go.Dockerfile` (any Go service), `node-mcp.Dockerfile` (E2/H5 MCP servers), `ceg.Dockerfile` (the `ceg` CLI) | building images |
| [`compose/`](compose) | Docker Compose stack with one Caddy TLS gateway; profiles `core` (default), `soc`, `chain`, `tools` | one machine: a lab, a team server, a demo |
| [`helm/ceg/`](helm/ceg) | Helm chart, the single source of truth for Kubernetes | any Kubernetes cluster |
| [`k8s/`](k8s) | Plain manifests rendered from the chart, applied with kustomize | Kubernetes without Helm |
| [`terraform/`](terraform) | `modules/ceg-platform` (any cluster), roots `kubernetes/` (existing cluster) and `aws/` (VPC + EKS + RDS + ECR + KMS + Secrets Manager) | infrastructure as code |
| [`scripts/`](scripts) | `gen-keys.sh`, `k8s-secrets.sh`, `push-images.sh`, `render-k8s.sh`, `k8s-smoke.sh` | keys, secrets, images, checks |

## What gets deployed

```
                         ┌──────────────── gateway (Caddy: TLS, routing, headers, body limits) ────────────────┐
 clients / agents ──────▶│ /intel  /mcp/intel  /mcp/investigation  /temporal  /stablecoin  /travelrule  /pay  /attest │
                         └──────┬──────────┬──────────────┬──────────────┬──────────┬────────────┬──────┬──────┬──────┘
                              E1 API     E2 MCP        H5 MCP ──────▶ N4 temporal  H4 risk     H8 rules  H1 pay N8 verifier
                                ▲          │              │              │                                  │
                                └──────────┴──────────────┴──── uses ────┘ PostgreSQL ◀─────────────────────┘
 soc profile:   E4 intel-collector, H3 siem-connector → OpenSearch → Grafana (Web3 SOC dashboard)
 chain profile: H6 crosschain-monitor watching two local anvil chains
 jobs:          N10 riskdiff (daily), N3 custody chaos (weekly) as Kubernetes CronJobs; `ceg` for ad-hoc runs
```

| Route | Service | Product | Auth |
|---|---|---|---|
| `/intel/v1/addresses/{chain}/{address}/{risk,labels,sanctions,behavior,fund-flow}` | intel-api | E1 | `X-API-Key` |
| `/mcp/intel` | intel-mcp (Streamable HTTP) | E2 | `Authorization: Bearer` (MCP token) |
| `/mcp/investigation` | investigation-mcp | H5 | `Authorization: Bearer` (MCP token) |
| `/temporal/v1/labels/...` | temporal-intel | N4 | read / write keys |
| `/stablecoin/v1/assess` | stablecoin-risk | H4 | bearer key |
| `/travelrule/v1/decide`, `/v1/ivms101/validate`, … | travelrule | H8 | bearer token |
| `/pay/v1/...` | payment-gateway | H1 | agent tokens |
| `/attest/v1/nonce`, `/attest/v1/verify` | runtime-attestation | N8 | bearer key |

Every route also answers `GET /<route>/healthz`. Products that are CLIs (N1, N2, N5, N6, N7, N9, H2, H7)
run from the `ceg` image (`docker compose --profile tools run --rm ceg …`) or locally.

## 1. Docker Compose (one machine)

Requires Docker with Compose v2 and `openssl`.

```sh
cd infro/compose
scripts/init.sh                   # once: secrets/ (0700) and .env (0600); keys made with the ceg image
docker compose up -d --build --wait
scripts/smoke.sh                  # 17 checks through https://localhost:8443
```

The same steps from the repository root are `make infro-up`, `make infro-smoke` and `make infro-down`.

- **Gateway:** `https://localhost:8443` (`CEG_DOMAIN`, `CEG_BIND` and `CEG_HTTPS_PORT` in `.env`). `localhost` gets a certificate from
  Caddy's internal CA. Set `CEG_DOMAIN=ceg.example.com` and `CEG_BIND=0.0.0.0` on a server with DNS and ports 80/443, and Caddy
  obtains a Let's Encrypt certificate (then map port 443).
- **Credentials:** everything is in `.env`, and the MCP bearer token is in `secrets/mcp_analyst_token`. To rotate one, delete it and run
  `scripts/init.sh` again.
- **More services:** `docker compose --profile soc up -d` adds the SIEM pipeline, OpenSearch and Grafana (`http://127.0.0.1:3000`,
  user `admin`, password in `secrets/grafana_admin_password`). `--profile chain` adds two anvil chains and the cross-chain monitor. If port 3000 is taken, set
  `CEG_GRAFANA_PORT` in `.env`.
- **CLI:** `docker compose --profile tools run --rm ceg supplychain scan -format text /work` (put files in `compose/work/`).
- **Configuration:** `config/` holds the gateway routes (`caddy/Caddyfile`), H1 agents and budgets (`payment-gateway.json`), the H8
  service, the N8 reference policy (`attest-policy.json`), and the E4, H3 and H6 configs. Change a file, then `docker compose up -d`.
- **Real intelligence providers:** the bundled `intel-api` serves the deterministic mock dataset. Point consumers
  at real providers with `CEG_INTEL_PROVIDERS` (for example `ofac,evm,esplora`) plus the provider variables listed in
  [`go/intel-sdk/README.md`](../go/intel-sdk/README.md).

## 2. Kubernetes with Helm

```sh
# images: build and push to your registry (multi-arch with buildx; CEG_PLATFORM=linux/amd64 for x86 nodes)
infro/scripts/push-images.sh registry.example.com/ceg 0.1.1
# signing keys (H1 payer key, H1 decision-log key, H5 evidence key) into infro/.keys, then a Secret
infro/scripts/gen-keys.sh
kubectl create namespace ceg && kubectl label ns ceg pod-security.kubernetes.io/enforce=restricted
kubectl -n ceg create secret generic ceg-keys --from-file=infro/.keys/evidence-key.json \
  --from-file=infro/.keys/pay-key --from-file=infro/.keys/pay-log-key.json
helm install ceg infro/helm/ceg -n ceg --set global.registry=registry.example.com/ceg
KUBE_CONTEXT=$(kubectl config current-context) infro/scripts/k8s-smoke.sh ceg ceg-secrets
```

- **Secrets:** without `secrets.existingSecret`, the chart creates `ceg-secrets` with random values. They are kept on upgrade and
  on uninstall (`helm.sh/resource-policy: keep`). For production, provide your own secret through External Secrets, Sealed
  Secrets or Terraform, with the keys listed in `values.yaml`.
- **Database:** an in-cluster PostgreSQL StatefulSet runs by default. For production, set `postgres.enabled=false` and add `database-url` to the secret.
- **Exposure:** the gateway is a `ClusterIP` Service. Enable `gateway.ingress` (TLS at your ingress controller) or set
  `gateway.service.type=LoadBalancer`. Restrict who reaches it with `networkPolicy.gatewayFrom`.
- **Optional parts:** `services.intel-collector.enabled`, `services.siem-connector.enabled`,
  `services.crosschain-monitor.enabled` (set its RPCs and contracts in `config`) and `cronJobs.*.enabled`.
- **Images by digest:** set `global.tag=sha256:…`, or set a full `services.<name>.image` reference.

## 3. Kubernetes without Helm

```sh
kubectl apply -f infro/k8s/namespace.yaml
infro/scripts/k8s-secrets.sh ceg          # creates ceg-secrets (random) and ceg-keys (gen-keys.sh)
kubectl apply -k infro/k8s                 # edit images: in infro/k8s/kustomization.yaml first
```

`infro/k8s/ceg.yaml` is generated by `make infro-render`. Do not edit it by hand: change the chart and re-render.

## 4. Terraform

**Any existing cluster** (kind, k3s, GKE, AKS, EKS, …):

```sh
infro/scripts/gen-keys.sh
cd infro/terraform/kubernetes
terraform init
terraform apply -var kube_context=my-cluster -var registry=registry.example.com/ceg
terraform output -raw mcp_analyst_token
```

**AWS**, which creates the VPC (3 AZs, NAT, flow logs), EKS (private nodes, IMDSv2, KMS-encrypted secrets, control-plane
logs, VPC CNI network policies), RDS PostgreSQL 17 (private, encrypted, Multi-AZ, TLS-only, master password managed by
RDS in Secrets Manager, 14-day backups, deletion protection), 12 ECR repositories (immutable tags, scan on push,
KMS), and a copy of the generated API keys in Secrets Manager:

```sh
infro/scripts/gen-keys.sh
cd infro/terraform/aws
cp backend.tf.example backend.tf && cp terraform.tfvars.example terraform.tfvars   # edit both
terraform init
terraform apply -var deploy_platform=false                       # infrastructure (~20 min)
../../scripts/push-images.sh "$(terraform output -raw ecr_registry)" 0.1.1
aws eks update-kubeconfig --name "$(terraform output -raw cluster_name)"
terraform apply                                                  # the platform
```

The gateway gets an **internal** NLB. Put your own ALB/WAF, VPN or zero-trust proxy in front of it. The Terraform state
contains secrets (API keys, database URL), so keep it in the encrypted S3 backend from `backend.tf.example`.

## Security model

- **Containers:** containers run as non-root (uid 65532) with a read-only root filesystem, no Linux capabilities (the
  gateway keeps only `NET_BIND_SERVICE`, which the Caddy binary needs), `no-new-privileges` / `allowPrivilegeEscalation: false`, the
  RuntimeDefault seccomp profile, no service-account token, and resource limits. The namespace enforces the Pod Security **restricted**
  profile, and every workload passes it.
- **Network:** only the gateway is published (Compose binds it to 127.0.0.1 by default). PostgreSQL sits on an internal-only
  network. In Kubernetes, NetworkPolicies deny all ingress except gateway → service, the documented service → service
  paths and service → PostgreSQL. `networkPolicy.restrictEgress=true` also limits egress to DNS and the namespace.
- **Secrets:** nothing secret lives in git or in the images. Services refuse to listen beyond loopback without API keys, keys are
  compared as SHA-256 in constant time, MCP tokens are stored only as hashes, and signing keys are installed with mode 0400 for
  the owning user only (the payment gateway refuses anything looser).
- **Supply chain:** the MCP images install pinned npm releases with `--ignore-scripts`. `push-images.sh` adds SBOM and provenance
  attestations. Pin base images by digest in production (`BUILD_IMAGE` / `RUNTIME_IMAGE` / `NODE_IMAGE` build args).
- **Checks:** `make infro-check` re-renders `k8s/`, then runs `helm lint`, the Compose config check, kubeconform (strict, Kubernetes 1.33),
  `terraform fmt` and `terraform validate`. The CI Checkov job scans `infro/`. Findings accepted by design:
  `CKV_DOCKER_2` (distroless images have no shell for a `HEALTHCHECK`; orchestrator probes are used instead),
  `CKV_K8S_11` (no CPU limits, to avoid throttling; memory is limited), `CKV_K8S_15` / `CKV_K8S_43` (pull policy and digests are
  configurable), `CKV_K8S_35` (services read API keys from the environment), `CKV_K8S_40` (PostgreSQL runs as the
  image's uid 70), `CKV_TF_1` (registry modules are version-pinned), and `CKV2_AWS_57` (the API-key mirror is rotated by Terraform).

## Verified

The Compose stack (`core`, `soc` and `chain` profiles) was built and its smoke test passed. The Helm chart was installed through the
Terraform `kubernetes` root on a kind cluster, under the restricted Pod Security profile, and its smoke test and both CronJobs
passed. The AWS root passed `terraform validate` against the pinned registry modules but was not applied (it creates billable resources).

## Upgrading

Build and push the new images with a new tag, then run `helm upgrade ceg infro/helm/ceg --reuse-values --set global.tag=<new>`
or `terraform apply -var image_tag=<new>`. For Compose: `git pull && docker compose up -d --build`. Data
(PostgreSQL, audit logs, decision logs, cases) lives in volumes and PVCs and survives upgrades. Back up PostgreSQL and
the `travelrule`, `payment-gateway` and `investigation-mcp` volumes: they hold the hash-chained audit and decision logs.
