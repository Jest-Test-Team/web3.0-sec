package intent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"
)

// RPC is a minimal Ethereum JSON-RPC client implementing [Caller].
type RPC struct {
	URL    string
	Client *http.Client
	id     atomic.Int64
}

// NewRPC returns a client with a 30 s timeout.
func NewRPC(url string) *RPC { return &RPC{URL: url, Client: &http.Client{Timeout: 30 * time.Second}} }

// Call invokes method and decodes the result into out.
func (r *RPC) Call(ctx context.Context, method string, params []any, out any) error {
	if params == nil {
		params = []any{}
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": r.id.Add(1), "method": method, "params": params})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.Client.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	var env struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		return fmt.Errorf("%s: HTTP %d: %w", method, resp.StatusCode, err)
	}
	if env.Error != nil {
		return fmt.Errorf("%s: %s (%d)", method, env.Error.Message, env.Error.Code)
	}
	if env.Result == nil {
		return fmt.Errorf("%s: response has no result", method)
	}
	return json.Unmarshal(env.Result, out)
}
