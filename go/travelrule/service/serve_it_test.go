//go:build integration

package service

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/travelrule"
)

// TestServeOverTCP runs the real listener (not httptest) and decides over the network.
func TestServeOverTCP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e, err := travelrule.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	t.Setenv("TR_IT_TOKENS", "it-token")
	cfg, _ := ParseConfig([]byte(`{"listen":"` + addr + `","tokens_env":"TR_IT_TOKENS","audit":{"path":"` + filepath.Join(t.TempDir(), "a.jsonl") + `"}}`))
	s, err := New(ctx, e, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.ListenAndServe(ctx) }()
	var resp *http.Response
	for i := 0; i < 50; i++ {
		if resp, err = http.Get("http://" + addr + "/healthz"); err == nil {
			resp.Body.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/v1/decide", bytes.NewReader(example(t, "transfer-unhosted-unverified.json")))
	req.Header.Set("Authorization", "Bearer it-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Decision travelrule.Decision `json:"decision"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if out.Decision.Decision != travelrule.Hold {
		t.Fatalf("got %+v", out.Decision)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
