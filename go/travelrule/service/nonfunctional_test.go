package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/travelrule"
)

func decisionEngine(t testing.TB) (context.Context, *travelrule.Engine) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	e, err := travelrule.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return ctx, e
}

func decisionServer(t testing.TB, ctx context.Context, e *travelrule.Engine, path string, policies ...string) (*Server, *httptest.Server) {
	t.Helper()
	t.Setenv("TR_LOCAL_TEST_TOKENS", "")
	cfg, err := ParseConfig([]byte(`{"tokens_env":"TR_LOCAL_TEST_TOKENS","audit":{"actor":"local-test"}}`))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Audit.Path = path
	cfg.Policies = policies
	s, err := New(ctx, e, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return s, ts
}

func decisionClient(t testing.TB) *http.Client {
	t.Helper()
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{
		Transport: transport,
		Timeout:   5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type decisionReply struct {
	Decision travelrule.Decision
	Audit    travelrule.AuditRecord
}

func requestDecision(ctx context.Context, client *http.Client, url string, body []byte, id string) (decisionReply, error) {
	var reply decisionReply
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url+"/v1/decide", bytes.NewReader(body))
	if err != nil {
		return reply, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return reply, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return reply, fmt.Errorf("decide returned %s", resp.Status)
	}
	if err := json.NewDecoder(resp.Body).Decode(&reply); err != nil {
		return reply, err
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return reply, err
	}
	d, a := reply.Decision, reply.Audit
	if d.TransferID != id || d.Decision != travelrule.Allow || d.DecisionID == "" || d.InputHash == "" ||
		d.Applied.PolicyHash == "" || a.Hash == "" || a.TransferID != id || a.Decision != d.Decision ||
		a.DecisionID != d.DecisionID || a.InputHash != d.InputHash || a.PolicyHash != d.Applied.PolicyHash {
		return reply, fmt.Errorf("invalid decision or audit response for %s", id)
	}
	return reply, nil
}

// Opening the persisted log verifies sequence, previous hashes and record hashes.
func checkPersistedAudit(t testing.TB, ctx context.Context, e *travelrule.Engine, path string, replies []travelrule.AuditRecord) []travelrule.AuditRecord {
	t.Helper()
	log, err := travelrule.OpenAuditLog(ctx, e, path, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	records := log.Records(0)
	if len(records) != len(replies) {
		t.Fatalf("persisted %d records for %d accepted requests", len(records), len(replies))
	}
	seen := make([]bool, len(records))
	for _, reply := range replies {
		if reply.Seq >= uint64(len(records)) || seen[reply.Seq] || !reflect.DeepEqual(records[reply.Seq], reply) {
			t.Fatalf("response for %s has a duplicate, missing or mismatched record at sequence %d", reply.TransferID, reply.Seq)
		}
		seen[reply.Seq] = true
	}
	return records
}

func TestConcurrentDecisionsPersistAndResumeAuditChain(t *testing.T) {
	const requests = 12
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	var fixture travelrule.Transfer
	if err := json.Unmarshal(example(t, "transfer-eu-hosted.json"), &fixture); err != nil {
		t.Fatal(err)
	}
	replies := make([]travelrule.AuditRecord, requests+1)
	var head string
	if !t.Run("concurrent", func(t *testing.T) {
		ctx, e := decisionEngine(t)
		_, ts := decisionServer(t, ctx, e, path)
		client := decisionClient(t)
		bodies := make([][]byte, requests)
		ids := make([]string, requests)
		for i := range requests {
			transfer := fixture
			transfer.ID = fmt.Sprintf("concurrent-%d", i)
			body, err := json.Marshal(transfer)
			if err != nil {
				t.Fatal(err)
			}
			bodies[i], ids[i] = body, transfer.ID
		}
		start := make(chan struct{})
		var workers sync.WaitGroup
		for i, body := range bodies {
			workers.Go(func() {
				<-start
				reply, err := requestDecision(ctx, client, ts.URL, body, ids[i])
				if err != nil {
					t.Error(err)
					return
				}
				replies[i] = reply.Audit
			})
		}
		close(start)
		workers.Wait()
		if !t.Failed() {
			records := checkPersistedAudit(t, ctx, e, path, replies[:requests])
			head = records[requests-1].Hash
		}
	}) {
		return
	}
	t.Run("restart", func(t *testing.T) {
		ctx, e := decisionEngine(t)
		_, ts := decisionServer(t, ctx, e, path)
		client := decisionClient(t)
		reply, err := requestDecision(ctx, client, ts.URL, example(t, "transfer-eu-hosted.json"), fixture.ID)
		if err != nil {
			t.Fatal(err)
		}
		if reply.Audit.Seq != requests || reply.Audit.Prev != head {
			t.Fatalf("restart appended at sequence %d with previous hash %q, want %d and %q", reply.Audit.Seq, reply.Audit.Prev, requests, head)
		}
		replies[requests] = reply.Audit
		checkPersistedAudit(t, ctx, e, path, replies)
	})
}

func TestFailedPolicyReloadRetainsLastValidPolicy(t *testing.T) {
	ctx, e := decisionEngine(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	baseline, err := e.Baseline(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, baseline, 0o600); err != nil {
		t.Fatal(err)
	}
	s, ts := decisionServer(t, ctx, e, filepath.Join(dir, "audit.jsonl"), path)
	client := decisionClient(t)
	body := example(t, "transfer-eu-hosted.json")
	before, err := requestDecision(ctx, client, ts.URL, body, "wd-1001")
	if err != nil {
		t.Fatal(err)
	}
	s.mu.RLock()
	policies := slices.Clone(s.summary)
	s.mu.RUnlock()
	if err := os.WriteFile(path, []byte(`{"version":`), 0o600); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/v1/policies/reload", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var failure struct{ Error apiError }
	if err := json.NewDecoder(resp.Body).Decode(&failure); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnprocessableEntity || failure.Error.Code != "reload_failed" {
		t.Fatalf("reload returned %s with code %q", resp.Status, failure.Error.Code)
	}
	after, err := requestDecision(ctx, client, ts.URL, body, "wd-1001")
	if err != nil {
		t.Fatal(err)
	}
	s.mu.RLock()
	samePolicies := slices.Equal(s.summary, policies)
	s.mu.RUnlock()
	if !samePolicies || !reflect.DeepEqual(after.Decision, before.Decision) {
		t.Fatal("failed reload changed the policy or its decision")
	}
}

func BenchmarkDecideHTTP(b *testing.B) {
	for _, clients := range []int{1, 4} {
		b.Run(fmt.Sprintf("clients_%d", clients), func(b *testing.B) {
			b.StopTimer()
			const maxRequests = 256
			if b.N > maxRequests {
				b.Fatalf("use a fixed -benchtime=100x to stay within %d requests per sample", maxRequests)
			}
			ctx, e := decisionEngine(b)
			path := filepath.Join(b.TempDir(), "audit.jsonl")
			_, ts := decisionServer(b, ctx, e, path)
			body := example(b, "transfer-eu-hosted.json")
			latencies := make([]time.Duration, b.N)
			replies := make([]travelrule.AuditRecord, b.N)
			start := make(chan struct{})
			var workers sync.WaitGroup
			for worker := range clients {
				client := decisionClient(b)
				workers.Go(func() {
					<-start
					for i := worker; i < b.N; i += clients {
						begin := time.Now()
						reply, err := requestDecision(ctx, client, ts.URL, body, "wd-1001")
						latencies[i] = time.Since(begin)
						if err != nil {
							b.Error(err)
							return
						}
						replies[i] = reply.Audit
					}
				})
			}
			b.ReportAllocs()
			b.ResetTimer()
			b.StartTimer()
			close(start)
			workers.Wait()
			b.StopTimer()
			if b.Failed() {
				return
			}
			checkPersistedAudit(b, ctx, e, path, replies)
			slices.Sort(latencies)
			b.ReportMetric(float64(latencies[int(math.Ceil(0.50*float64(b.N)))-1]), "p50-ns")
			b.ReportMetric(float64(latencies[int(math.Ceil(0.95*float64(b.N)))-1]), "p95-ns")
			b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
		})
	}
}
