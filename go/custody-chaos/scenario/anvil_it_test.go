//go:build integration

package scenario

import (
	"context"
	"os"
	"testing"
)

// Runs against the compose lab (deploy/compose/dev.yml): anvil on 8545 and, when
// CEG_CHAOS_TOXIPROXY is set (http://127.0.0.1:8474), the primary RPC goes through Toxiproxy.
func TestAnvilScenarios(t *testing.T) {
	if os.Getenv("CEG_IT") == "" {
		t.Skip("set CEG_IT=1 with the compose lab running")
	}
	for _, y := range []string{
		`name: anvil-baseline
chain: anvil
seed: 101
steps: 6
recovery_steps: 30
custody: {confirmations: 2, reorg_watch: 4}
expect: {min_completion: 1.0}`,
		`name: anvil-reorg
chain: anvil
seed: 102
steps: 10
recovery_steps: 40
custody: {confirmations: 1, reorg_watch: 8}
faults: [{type: chain_reorg, at: 8, depth: 4}]
expect: {alerts: [REORG_DETECTED], min_completion: 1.0}`,
		`name: anvil-rpc-down
chain: anvil
seed: 103
steps: 8
recovery_steps: 30
custody: {confirmations: 2, reorg_watch: 4}
faults: [{type: rpc_unavailable, from: 2, to: 6, mode: down}]
expect: {min_completion: 1.0}`,
	} {
		s, err := Parse([]byte(y))
		if err != nil {
			t.Fatal(err)
		}
		t.Run(s.Name, func(t *testing.T) {
			r := Run(context.Background(), s)
			if r.Error != "" {
				t.Fatal(r.Error)
			}
			t.Logf("%+v alerts=%v", r.Metrics, r.Alerts)
			if !r.Passed {
				t.Fatalf("%+v %+v", r.Expect, r.Invariants)
			}
		})
	}
}
