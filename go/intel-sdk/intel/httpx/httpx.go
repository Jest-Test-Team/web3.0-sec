// Package httpx is the shared HTTP transport for REST intelligence providers: JSON encoding,
// request-ID propagation, response hashing for provenance, credit headers and error normalization.
package httpx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
)

// MaxBody caps response bodies (16 MiB) to bound memory on hostile or broken upstreams.
const MaxBody = 16 << 20

// Client is a small JSON REST client.
type Client struct {
	Provider string
	BaseURL  string
	HTTP     *http.Client
	Headers  map[string]string
	// RequestIDHeader is sent with the context's request ID and read back (default X-Request-Id).
	RequestIDHeader string
	// ParseError extracts (code, message) from an error body; nil uses {"error":{"code","message"}}.
	ParseError func(body []byte) (code, message string)
}

// Response carries the raw body plus metadata used for provenance.
type Response struct {
	Status          int
	Body            []byte
	SHA256          string
	RequestID       string
	CreditCost      *uint64
	CreditRemaining *uint64
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// Do performs a request. body, when non-nil, is JSON-encoded. Non-2xx responses return *intel.ProviderError.
func (c *Client) Do(ctx context.Context, method, path string, query url.Values, body any) (*Response, error) {
	u := c.BaseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "chain-evidence-guard-intel-sdk/0.1")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range c.Headers {
		req.Header.Set(k, v)
	}
	ridHeader := c.RequestIDHeader
	if ridHeader == "" {
		ridHeader = "X-Request-Id"
	}
	if rid := intel.RequestID(ctx); rid != "" {
		req.Header.Set(ridHeader, rid)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, &intel.ProviderError{Provider: c.Provider, Code: "transport_error", Message: err.Error(), RequestID: intel.RequestID(ctx)}
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return nil, &intel.ProviderError{Provider: c.Provider, Status: resp.StatusCode, Code: "read_error", Message: err.Error()}
	}
	if len(raw) > MaxBody {
		return nil, &intel.ProviderError{Provider: c.Provider, Status: resp.StatusCode, Code: "response_too_large"}
	}
	sum := sha256.Sum256(raw)
	out := &Response{Status: resp.StatusCode, Body: raw, SHA256: hex.EncodeToString(sum[:]), RequestID: resp.Header.Get(ridHeader)}
	if out.RequestID == "" {
		out.RequestID = intel.RequestID(ctx)
	}
	out.CreditCost = headerUint(resp.Header, "X-Credit-Cost")
	out.CreditRemaining = headerUint(resp.Header, "X-Credit-Remaining")
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		pe := &intel.ProviderError{Provider: c.Provider, Status: resp.StatusCode, RequestID: out.RequestID}
		parse := c.ParseError
		if parse == nil {
			parse = DefaultParseError
		}
		pe.Code, pe.Message = parse(raw)
		if pe.Code == "" {
			pe.Code = http.StatusText(resp.StatusCode)
		}
		if ra := resp.Header.Get("Retry-After"); ra != "" {
			if s, err := strconv.Atoi(ra); err == nil {
				pe.RetryAfter = time.Duration(s) * time.Second
			}
		}
		return out, pe
	}
	return out, nil
}

// DefaultParseError reads {"error":{"code":"...","message":"..."}}.
func DefaultParseError(body []byte) (string, string) {
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil {
		return e.Error.Code, e.Error.Message
	}
	return "", truncate(string(body), 200)
}

func headerUint(h http.Header, k string) *uint64 {
	if v := h.Get(k); v != "" {
		if n, err := strconv.ParseUint(v, 10, 64); err == nil {
			return &n
		}
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// Envelope is the common {"data":..., "meta":{...}} success shape.
type Envelope[T any] struct {
	Data T    `json:"data"`
	Meta Meta `json:"meta"`
}

// Meta is the common success metadata.
type Meta struct {
	RequestID       string  `json:"request_id"`
	CreditCost      *uint64 `json:"credit_cost,omitempty"`
	CreditRemaining *uint64 `json:"credit_remaining,omitempty"`
}

// Decode unmarshals an Envelope and merges body meta over header values in r.
func Decode[T any](r *Response) (*Envelope[T], error) {
	var env Envelope[T]
	if err := json.Unmarshal(r.Body, &env); err != nil {
		return nil, fmt.Errorf("httpx: decode: %w", err)
	}
	if env.Meta.RequestID == "" {
		env.Meta.RequestID = r.RequestID
	}
	if env.Meta.CreditCost == nil {
		env.Meta.CreditCost = r.CreditCost
	}
	if env.Meta.CreditRemaining == nil {
		env.Meta.CreditRemaining = r.CreditRemaining
	}
	return &env, nil
}
