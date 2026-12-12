package faults

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Toxiproxy drives a Toxiproxy server (deploy/compose: port 8474) to fail real network paths,
// e.g. the primary RPC endpoint in front of anvil.
type Toxiproxy struct {
	API    string // http://127.0.0.1:8474
	Client *http.Client
}

func (t *Toxiproxy) do(ctx context.Context, method, path string, body any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, t.API+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c := t.Client
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && !(method == http.MethodPost && path == "/proxies" && resp.StatusCode == http.StatusConflict) {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("toxiproxy %s %s: %d %s", method, path, resp.StatusCode, b)
	}
	return nil
}

// Ensure creates (or resets) a proxy listen -> upstream.
func (t *Toxiproxy) Ensure(ctx context.Context, name, listen, upstream string) error {
	_ = t.do(ctx, http.MethodDelete, "/proxies/"+name, nil)
	return t.do(ctx, http.MethodPost, "/proxies", map[string]any{"name": name, "listen": listen, "upstream": upstream, "enabled": true})
}

// Apply puts the proxy into the fault mode.
func (t *Toxiproxy) Apply(ctx context.Context, name string, sp Spec) error {
	switch sp.Mode {
	case Down:
		return t.do(ctx, http.MethodPost, "/proxies/"+name, map[string]any{"enabled": false})
	case Timeout:
		return t.do(ctx, http.MethodPost, "/proxies/"+name+"/toxics", map[string]any{"name": "chaos", "type": "timeout", "stream": "downstream", "attributes": map[string]any{"timeout": 0}})
	case Latency:
		return t.do(ctx, http.MethodPost, "/proxies/"+name+"/toxics", map[string]any{"name": "chaos", "type": "latency", "stream": "downstream", "attributes": map[string]any{"latency": sp.Latency.Milliseconds()}})
	case Flaky:
		return t.do(ctx, http.MethodPost, "/proxies/"+name+"/toxics", map[string]any{"name": "chaos", "type": "reset_peer", "stream": "downstream", "toxicity": sp.Probability, "attributes": map[string]any{"timeout": 0}})
	}
	return fmt.Errorf("toxiproxy: mode %s not supported", sp.Mode)
}

// Clear removes the fault.
func (t *Toxiproxy) Clear(ctx context.Context, name string) error {
	_ = t.do(ctx, http.MethodDelete, "/proxies/"+name+"/toxics/chaos", nil)
	return t.do(ctx, http.MethodPost, "/proxies/"+name, map[string]any{"enabled": true})
}

// Delete removes the proxy.
func (t *Toxiproxy) Delete(ctx context.Context, name string) error {
	return t.do(ctx, http.MethodDelete, "/proxies/"+name, nil)
}
