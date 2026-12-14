COMPOSE := docker compose -f deploy/compose/dev.yml

.PHONY: test test-rust test-go test-ts codegen codegen-check wasm infra-up infra-down it chaos chaos-lab infro-up infro-down infro-smoke infro-render infro-check

test: test-rust test-go test-ts

test-rust:
	cargo test --workspace --all-features -q

test-go:
	go list -f '{{.Dir}}' -m | xargs -I{} sh -c 'cd {} && go test ./...'

test-ts:
	pnpm -r test

codegen:
	pnpm codegen
	node tools/vendor-wasm-host.ts

codegen-check: codegen
	git diff --exit-code -- schemas packages/types/src/generated.ts
	node tools/vendor-wasm-host.ts --check

wasm:
	tools/build-all-wasm.sh

infra-up:
	$(COMPOSE) up -d --build --wait

infra-down:
	$(COMPOSE) down -v

# integration tests (need infra-up); packages opt in with the `integration` build tag / CEG_IT=1
it:
	CEG_IT=1 cargo test -q -p ceg-evidence --test anvil
	CEG_IT=1 cargo test -q -p ceg-intent --test anvil
	CEG_IT=1 go list -f '{{.Dir}}' -m | xargs -I{} sh -c 'cd {} && CEG_IT=1 go test -tags integration ./...'
	CEG_IT=1 pnpm -r --if-present test:it

# N3: custody chaos suite (simulated, ~10 s) and the full lab (anvil + Toxiproxy + SoftHSM2 in Docker)
chaos:
	cd go/custody-chaos && go run ./cmd/custody-chaos run -out ../../benchmark/custody-resilience/results/latest ../../benchmark/custody-resilience/scenarios

chaos-lab:
	docker compose -f benchmark/custody-resilience/compose.yml up --build --exit-code-from custody-chaos; \
	  rc=$$?; docker compose -f benchmark/custody-resilience/compose.yml down; exit $$rc

# Self-hosting (infro/): the full platform behind one TLS gateway. PROFILES="soc chain" adds the
# SIEM pipeline and the cross-chain monitor. infro-down keeps data volumes.
INFRO := docker compose --project-directory infro/compose -f infro/compose/docker-compose.yml
PROFILES ?=
infro-up:
	infro/compose/scripts/init.sh
	$(INFRO) $(foreach p,$(PROFILES),--profile $(p)) up -d --build --wait

infro-down:
	$(INFRO) --profile soc --profile chain --profile tools down

infro-smoke:
	infro/compose/scripts/smoke.sh

# Re-render infro/k8s from the Helm chart; infro-check lints and validates every IaC artifact.
infro-render:
	infro/scripts/render-k8s.sh

infro-check: infro-render
	git diff --exit-code -- infro/k8s
	helm lint infro/helm/ceg
	docker compose -f infro/compose/docker-compose.yml --env-file infro/compose/.env.example config -q 2>/dev/null || \
	  CEG_POSTGRES_PASSWORD=x CEG_INTEL_API_KEY=x CEG_TEMPORAL_READ_KEYS=x CEG_TEMPORAL_WRITE_KEYS=x CEG_STABLECOIN_API_KEYS=x \
	  CEG_TRAVELRULE_TOKENS=x CEG_ATTEST_API_KEYS=x CEG_PAYMENT_GATEWAY_TOKENS=x \
	  docker compose -f infro/compose/docker-compose.yml --env-file infro/compose/.env.example config -q
	kubectl kustomize infro/k8s | docker run --rm -i ghcr.io/yannh/kubeconform:v0.7.0 -strict -summary -kubernetes-version 1.33.0 -
	terraform -chdir=infro/terraform fmt -recursive -check
	for d in kubernetes aws; do terraform -chdir=infro/terraform/$$d init -backend=false -input=false >/dev/null && terraform -chdir=infro/terraform/$$d validate || exit 1; done
