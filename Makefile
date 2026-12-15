COMPOSE := docker compose -f deploy/compose/dev.yml

.PHONY: test test-rust test-go test-ts codegen codegen-check wasm infra-up infra-down it chaos chaos-lab robot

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

# H8 acceptance tests (Robot Framework): pip install -r tests/robot-framework/requirements.txt
robot:
	cd tests/robot-framework && robot -d results -x junit.xml --skiponfailure known-defect tests/
