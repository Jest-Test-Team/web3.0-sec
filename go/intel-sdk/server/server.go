// Package server exposes an intel.Client over the vendor-neutral Intelligence REST API
// (server/openapi.yaml). It powers both the mock server and the intelligence gateway.
package server

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
)

//go:embed openapi.yaml
var openAPI []byte

// OpenAPI returns the embedded spec.
func OpenAPI() []byte { return openAPI }

// Config configures the server.
type Config struct {
	Client *intel.Client
	// APIKeys, when non-empty, are accepted as X-API-Key or Bearer tokens; otherwise no auth.
	APIKeys []string
}

type handler struct {
	cfg Config
	mux *http.ServeMux
}

// New returns the API handler.
func New(cfg Config) http.Handler {
	h := &handler{cfg: cfg, mux: http.NewServeMux()}
	h.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	h.mux.HandleFunc("GET /openapi.yaml", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(openAPI)
	})
	h.mux.HandleFunc("GET /v1/usage", h.auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"data": cfg.Client.Guard().Usage(), "meta": map[string]string{"request_id": intel.RequestID(r.Context())}})
	}))
	route := func(op string, fn func(context.Context, t.Address, *http.Request) (any, *t.SourceProvenance, error)) {
		h.mux.HandleFunc("GET /v1/addresses/{chain}/{address}/"+op, h.auth(func(w http.ResponseWriter, r *http.Request) {
			a := t.Address{Chain: t.Chain(r.PathValue("chain")), Address: r.PathValue("address")}
			v, prov, err := fn(r.Context(), a, r)
			if err != nil {
				writeErr(w, r, err)
				return
			}
			meta := map[string]any{"request_id": intel.RequestID(r.Context())}
			if prov != nil && prov.CreditCost != nil {
				meta["credit_cost"] = *prov.CreditCost
			}
			if prov != nil && prov.CreditRemaining != nil {
				meta["credit_remaining"] = *prov.CreditRemaining
			}
			writeJSON(w, 200, map[string]any{"data": v, "meta": meta})
		}))
	}
	c := cfg.Client
	route("risk", func(ctx context.Context, a t.Address, _ *http.Request) (any, *t.SourceProvenance, error) {
		v, err := c.RiskScore(ctx, a)
		return v, provOf(v, err, func() *t.SourceProvenance { return &v.Provenance }), err
	})
	route("labels", func(ctx context.Context, a t.Address, _ *http.Request) (any, *t.SourceProvenance, error) {
		v, err := c.Labels(ctx, a)
		return v, provOf(v, err, func() *t.SourceProvenance { return &v.Provenance }), err
	})
	route("sanctions", func(ctx context.Context, a t.Address, _ *http.Request) (any, *t.SourceProvenance, error) {
		v, err := c.Sanctions(ctx, a)
		return v, provOf(v, err, func() *t.SourceProvenance { return &v.Provenance }), err
	})
	route("behavior", func(ctx context.Context, a t.Address, _ *http.Request) (any, *t.SourceProvenance, error) {
		v, err := c.Behavior(ctx, a)
		return v, provOf(v, err, func() *t.SourceProvenance { return &v.Provenance }), err
	})
	route("fund-flow", func(ctx context.Context, a t.Address, r *http.Request) (any, *t.SourceProvenance, error) {
		q, err := flowQuery(r)
		if err != nil {
			return nil, nil, err
		}
		v, err := c.FundFlow(ctx, a, q)
		return v, provOf(v, err, func() *t.SourceProvenance { return &v.Provenance }), err
	})
	return h
}

func provOf[T any](v *T, err error, f func() *t.SourceProvenance) *t.SourceProvenance {
	if err != nil || v == nil {
		return nil
	}
	return f()
}

type badRequest struct{ msg string }

func (b badRequest) Error() string { return b.msg }

func flowQuery(r *http.Request) (t.FlowQuery, error) {
	var q t.FlowQuery
	qs := r.URL.Query()
	i64 := func(k string) (*int64, error) {
		if s := qs.Get(k); s != "" {
			n, err := strconv.ParseInt(s, 10, 64)
			if err != nil {
				return nil, badRequest{k + " must be an integer"}
			}
			return &n, nil
		}
		return nil, nil
	}
	u32 := func(k string, max uint32) (*uint32, error) {
		if s := qs.Get(k); s != "" {
			n, err := strconv.ParseUint(s, 10, 32)
			if err != nil || n == 0 || uint32(n) > max {
				return nil, badRequest{k + " out of range"}
			}
			v := uint32(n)
			return &v, nil
		}
		return nil, nil
	}
	var err error
	if q.FromTS, err = i64("from_ts"); err != nil {
		return q, err
	}
	if q.ToTS, err = i64("to_ts"); err != nil {
		return q, err
	}
	if q.Depth, err = u32("depth", 5); err != nil {
		return q, err
	}
	q.Limit, err = u32("limit", 1000)
	return q, err
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rid := r.Header.Get("X-Request-Id")
	if rid == "" || len(rid) > 128 {
		rid = intel.NewRequestID()
	}
	w.Header().Set("X-Request-Id", rid)
	h.mux.ServeHTTP(w, r.WithContext(intel.WithRequestID(r.Context(), rid)))
}

func (h *handler) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if len(h.cfg.APIKeys) > 0 {
			got := r.Header.Get("X-API-Key")
			if got == "" {
				got = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			}
			ok := false
			for _, k := range h.cfg.APIKeys {
				if subtle.ConstantTimeCompare([]byte(got), []byte(k)) == 1 {
					ok = true
				}
			}
			if !ok {
				writeErrCode(w, r, 401, "unauthorized", "missing or invalid API key")
				return
			}
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErrCode(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg, "request_id": intel.RequestID(r.Context())}})
}

func writeErr(w http.ResponseWriter, r *http.Request, err error) {
	var br badRequest
	var pe *intel.ProviderError
	switch {
	case errors.As(err, &br):
		writeErrCode(w, r, 400, "bad_request", br.msg)
	case errors.Is(err, intel.ErrBudgetExceeded):
		writeErrCode(w, r, 402, "insufficient_credit", err.Error())
	case errors.Is(err, intel.ErrUnsupported):
		writeErrCode(w, r, 422, "unsupported", err.Error())
	case errors.As(err, &pe) && pe.Status == 429:
		if pe.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(pe.RetryAfter.Seconds())))
		}
		writeErrCode(w, r, 429, "rate_limited", pe.Error())
	case errors.As(err, &pe):
		writeErrCode(w, r, 502, "upstream_error", pe.Error())
	case strings.Contains(err.Error(), "required"):
		writeErrCode(w, r, 400, "bad_request", err.Error())
	default:
		writeErrCode(w, r, 500, "internal_error", "internal error")
	}
}
