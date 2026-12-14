[English](README.md) | **繁體中文**

# 自行架設 ChainEvidence Guard

此資料夾包含在自有基礎設施上執行本平台所需的一切：

| 路徑 | 內容 | 用途 |
|---|---|---|
| [`docker/`](docker) | Dockerfile：`go.Dockerfile`（任何 Go 服務）、`node-mcp.Dockerfile`（E2／H5 MCP 伺服器）、`ceg.Dockerfile`（`ceg` CLI） | 建置映像檔 |
| [`compose/`](compose) | 以單一 Caddy TLS 閘道為入口的 Docker Compose 堆疊；設定檔（profile）`core`（預設）、`soc`、`chain`、`tools` | 單一主機：實驗室、團隊伺服器、展示 |
| [`helm/ceg/`](helm/ceg) | Helm chart，Kubernetes 部署的唯一來源 | 任何 Kubernetes 叢集 |
| [`k8s/`](k8s) | 由 chart 渲染出的純清單，以 kustomize 套用 | 不使用 Helm 的 Kubernetes |
| [`terraform/`](terraform) | `modules/ceg-platform`（任何叢集）、根模組 `kubernetes/`（既有叢集）與 `aws/`（VPC + EKS + RDS + ECR + KMS + Secrets Manager） | 基礎設施即程式碼 |
| [`scripts/`](scripts) | `gen-keys.sh`、`k8s-secrets.sh`、`push-images.sh`、`render-k8s.sh`、`k8s-smoke.sh` | 金鑰、機密、映像檔、檢查 |

## 部署內容

```
                         ┌──────────────── gateway（Caddy：TLS、路由、標頭、請求大小限制） ─────────────────┐
 用戶端／代理 ──────────▶│ /intel  /mcp/intel  /mcp/investigation  /temporal  /stablecoin  /travelrule  /pay  /attest │
                         └──────┬──────────┬──────────────┬──────────────┬──────────┬────────────┬──────┬──────┬──────┘
                              E1 API     E2 MCP        H5 MCP ──────▶ N4 時態    H4 風險     H8 規則  H1 支付 N8 驗證
                                ▲          │              │              │                                  │
                                └──────────┴──────────────┴──── 使用 ────┘ PostgreSQL ◀─────────────────────┘
 soc 設定檔：   E4 intel-collector、H3 siem-connector → OpenSearch → Grafana（Web3 SOC 儀表板）
 chain 設定檔： H6 crosschain-monitor 監看兩條本機 anvil 鏈
 排程工作：     N10 riskdiff（每日）、N3 託管混沌測試（每週）為 Kubernetes CronJob；臨時執行用 `ceg`
```

| 路由 | 服務 | 產品 | 驗證方式 |
|---|---|---|---|
| `/intel/v1/addresses/{chain}/{address}/{risk,labels,sanctions,behavior,fund-flow}` | intel-api | E1 | `X-API-Key` |
| `/mcp/intel` | intel-mcp（Streamable HTTP） | E2 | `Authorization: Bearer`（MCP token） |
| `/mcp/investigation` | investigation-mcp | H5 | `Authorization: Bearer`（MCP token） |
| `/temporal/v1/labels/...` | temporal-intel | N4 | 讀取／寫入金鑰 |
| `/stablecoin/v1/assess` | stablecoin-risk | H4 | bearer 金鑰 |
| `/travelrule/v1/decide`、`/v1/ivms101/validate`… | travelrule | H8 | bearer token |
| `/pay/v1/...` | payment-gateway | H1 | 代理 token |
| `/attest/v1/nonce`、`/attest/v1/verify` | runtime-attestation | N8 | bearer 金鑰 |

每個路由也都提供 `GET /<路由>/healthz`。屬於 CLI 的產品（N1、N2、N5、N6、N7、N9、H2、H7）可從 `ceg` 映像檔執行
（`docker compose --profile tools run --rm ceg …`），或在本機執行。

## 1. Docker Compose（單一主機）

需要支援 Compose v2 的 Docker 與 `openssl`。

```sh
cd infro/compose
scripts/init.sh                   # 只需一次：secrets/（0700）與 .env（0600）；金鑰由 ceg 映像檔產生
docker compose up -d --build --wait
scripts/smoke.sh                  # 透過 https://localhost:8443 執行 17 項檢查
```

在儲存庫根目錄也可以使用 `make infro-up`、`make infro-smoke`、`make infro-down`。

- **閘道：** `https://localhost:8443`（`.env` 中的 `CEG_DOMAIN`、`CEG_BIND`、`CEG_HTTPS_PORT`）。`localhost` 使用 Caddy 內部 CA
  簽發的憑證；在有 DNS 且開放 80／443 埠的伺服器上設定 `CEG_DOMAIN=ceg.example.com` 與 `CEG_BIND=0.0.0.0`，Caddy 就會自動取得
  Let's Encrypt 憑證（此時請對應 443 埠）。
- **憑證資訊：** 全部位於 `.env`；MCP bearer token 在 `secrets/mcp_analyst_token`。要輪替某個值，刪除它後再執行一次
  `scripts/init.sh`。
- **更多服務：** `docker compose --profile soc up -d` 會加入 SIEM 管線、OpenSearch 與 Grafana（`http://127.0.0.1:3000`，
  帳號 `admin`，密碼在 `secrets/grafana_admin_password`）；`--profile chain` 會加入兩條 anvil 鏈與跨鏈監控。
  若 3000 埠已被占用，請在 `.env` 設定 `CEG_GRAFANA_PORT`。
- **CLI：** `docker compose --profile tools run --rm ceg supplychain scan -format text /work`（把檔案放在 `compose/work/`）。
- **設定：** `config/` 內有閘道路由（`caddy/Caddyfile`）、H1 代理與預算（`payment-gateway.json`）、H8 服務、N8 參考政策
  （`attest-policy.json`）以及 E4、H3、H6 的設定。修改檔案後執行 `docker compose up -d`。
- **實際情資供應者：** 內建的 `intel-api` 提供確定性的模擬資料集。要讓使用端改用實際供應者，請設定
  `CEG_INTEL_PROVIDERS`（例如 `ofac,evm,esplora`）以及 [`go/intel-sdk/README.zh-TW.md`](../go/intel-sdk/README.zh-TW.md) 所列的供應者變數。

## 2. 使用 Helm 部署到 Kubernetes

```sh
# 映像檔：建置並推送到你的 registry（以 buildx 建置多架構；x86 節點請設定 CEG_PLATFORM=linux/amd64）
infro/scripts/push-images.sh registry.example.com/ceg 0.1.1
# 簽章金鑰（H1 付款金鑰、H1 決策日誌金鑰、H5 證據金鑰）產生到 infro/.keys，再建立 Secret
infro/scripts/gen-keys.sh
kubectl create namespace ceg && kubectl label ns ceg pod-security.kubernetes.io/enforce=restricted
kubectl -n ceg create secret generic ceg-keys --from-file=infro/.keys/evidence-key.json \
  --from-file=infro/.keys/pay-key --from-file=infro/.keys/pay-log-key.json
helm install ceg infro/helm/ceg -n ceg --set global.registry=registry.example.com/ceg
KUBE_CONTEXT=$(kubectl config current-context) infro/scripts/k8s-smoke.sh ceg ceg-secrets
```

- **機密：** 未設定 `secrets.existingSecret` 時，chart 會建立含隨機值的 `ceg-secrets`。升級與解除安裝時都會保留這些值
  （`helm.sh/resource-policy: keep`）。正式環境請透過 External Secrets、Sealed Secrets 或 Terraform 提供自己的 Secret，
  鍵名見 `values.yaml`。
- **資料庫：** 預設在叢集內執行 PostgreSQL StatefulSet。正式環境請設定 `postgres.enabled=false`，並在 Secret 中加入 `database-url`。
- **對外開放：** 閘道是 `ClusterIP` Service。可啟用 `gateway.ingress`（由 ingress controller 終結 TLS）或設定
  `gateway.service.type=LoadBalancer`，並以 `networkPolicy.gatewayFrom` 限制可連入的來源。
- **選用元件：** `services.intel-collector.enabled`、`services.siem-connector.enabled`、
  `services.crosschain-monitor.enabled`（在 `config` 設定 RPC 與合約）以及 `cronJobs.*.enabled`。
- **以摘要固定映像檔：** 設定 `global.tag=sha256:…`，或直接設定完整的 `services.<名稱>.image` 參照。

## 3. 不使用 Helm 部署到 Kubernetes

```sh
kubectl apply -f infro/k8s/namespace.yaml
infro/scripts/k8s-secrets.sh ceg          # 建立 ceg-secrets（隨機）與 ceg-keys（gen-keys.sh）
kubectl apply -k infro/k8s                 # 請先修改 infro/k8s/kustomization.yaml 中的 images:
```

`infro/k8s/ceg.yaml` 由 `make infro-render` 產生。請勿手動編輯：修改 chart 後重新渲染。

## 4. Terraform

**任何既有叢集**（kind、k3s、GKE、AKS、EKS…）：

```sh
infro/scripts/gen-keys.sh
cd infro/terraform/kubernetes
terraform init
terraform apply -var kube_context=my-cluster -var registry=registry.example.com/ceg
terraform output -raw mcp_analyst_token
```

**AWS** 會建立以下資源：

- VPC：3 個可用區、NAT、flow logs。
- EKS：私有節點、IMDSv2、以 KMS 加密 Secret、控制平面日誌、VPC CNI 網路政策。
- RDS PostgreSQL 17：私有、加密、Multi-AZ、僅允許 TLS、主密碼由 RDS 在 Secrets Manager 管理、保留 14 天備份、刪除保護。
- 12 個 ECR repository：不可變標籤、推送時掃描、KMS 加密。
- 一份存放在 Secrets Manager 的已產生 API 金鑰副本。

```sh
infro/scripts/gen-keys.sh
cd infro/terraform/aws
cp backend.tf.example backend.tf && cp terraform.tfvars.example terraform.tfvars   # 兩者都要編輯
terraform init
terraform apply -var deploy_platform=false                       # 先建立基礎設施（約 20 分鐘）
../../scripts/push-images.sh "$(terraform output -raw ecr_registry)" 0.1.1
aws eks update-kubeconfig --name "$(terraform output -raw cluster_name)"
terraform apply                                                  # 再部署平台
```

閘道使用**內部** NLB，請在前方加上你自己的 ALB／WAF、VPN 或零信任代理。Terraform state 含有機密（API 金鑰、資料庫 URL），
請存放在 `backend.tf.example` 所示的加密 S3 後端。

## 安全模型

- **容器：** 以非 root 身分執行（uid 65532）、根檔案系統唯讀、不具任何 Linux capability（閘道只保留 Caddy 執行檔所需的
  `NET_BIND_SERVICE`）、`no-new-privileges`／`allowPrivilegeEscalation: false`、RuntimeDefault seccomp、不掛載 service
  account token，並設有資源限制。命名空間強制套用 Pod Security **restricted** 等級，所有工作負載皆符合。
- **網路：** 只有閘道對外公開（Compose 預設綁定 127.0.0.1）。PostgreSQL 位於僅限內部的網路。在 Kubernetes 中，
  NetworkPolicy 預設拒絕所有連入，只允許閘道 → 服務、文件記載的服務 → 服務路徑，以及服務 → PostgreSQL；
  `networkPolicy.restrictEgress=true` 會進一步把連出限制為 DNS 與命名空間內部。
- **機密：** git 與映像檔中不含任何機密。服務在沒有 API 金鑰時拒絕監聽 loopback 以外的位址；金鑰以 SHA-256 進行常數時間比對；
  MCP token 只以雜湊值儲存；簽章金鑰以 0400 權限安裝，只有擁有者可讀（支付閘道會拒絕任何更寬鬆的權限）。
- **供應鏈：** MCP 映像檔以 `--ignore-scripts` 安裝固定版本的 npm 套件；`push-images.sh` 會附加 SBOM 與 provenance 證明。
  正式環境請以摘要固定基礎映像檔（建置參數 `BUILD_IMAGE`／`RUNTIME_IMAGE`／`NODE_IMAGE`）。
- **檢查：** `make infro-check` 會重新渲染 `k8s/`，接著執行 `helm lint`、Compose 設定檢查、kubeconform（嚴格模式，
  Kubernetes 1.33）、`terraform fmt` 與 `terraform validate`。CI 的 Checkov 工作會掃描 `infro/`。以下發現是刻意接受的設計：
  - `CKV_DOCKER_2`：distroless 映像檔沒有 shell 可執行 `HEALTHCHECK`，改由協調器的探針負責。
  - `CKV_K8S_11`：不設 CPU 限制以避免節流；記憶體有限制。
  - `CKV_K8S_15`／`CKV_K8S_43`：拉取政策與摘要都可設定。
  - `CKV_K8S_35`：服務從環境變數讀取 API 金鑰。
  - `CKV_K8S_40`：PostgreSQL 以映像檔的 uid 70 執行。
  - `CKV_TF_1`：registry 模組已固定版本。
  - `CKV2_AWS_57`：API 金鑰副本由 Terraform 輪替。

## 驗證結果

- **Compose：** 堆疊（`core`、`soc`、`chain` 設定檔）已建置，冒煙測試通過。
- **Helm：** chart 透過 Terraform `kubernetes` 根模組安裝到 kind 叢集，在 restricted Pod Security 等級下冒煙測試與兩個
  CronJob 皆通過。
- **AWS：** 根模組已以固定版本的 registry 模組通過 `terraform validate`，但未實際套用（會產生費用）。

## 升級

以新標籤建置並推送映像檔，接著執行 `helm upgrade ceg infro/helm/ceg --reuse-values --set global.tag=<新版>` 或
`terraform apply -var image_tag=<新版>`。Compose 則執行 `git pull && docker compose up -d --build`。

資料（PostgreSQL、稽核日誌、決策日誌、案件）存放在 volume 與 PVC 中，升級後仍會保留。請備份 PostgreSQL 以及 `travelrule`、
`payment-gateway`、`investigation-mcp` 的 volume，因為其中存有雜湊鏈結的稽核與決策日誌。
