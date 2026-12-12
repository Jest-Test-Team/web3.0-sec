// Package service is the Travel Rule policy decision HTTP service: versioned policy bundles
// (optionally signature-verified), pre-transaction decisions, IVMS101 validation and a
// hash-chained audit log. Request bodies are never logged: they carry PII.
package service

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/travelrule"
	"github.com/Jest-Test-Team/web3.0-sec/go/wasmhost"
)

// Config is the service configuration (JSON). Secrets come from the environment only.
type Config struct {
	Listen string `json:"listen,omitempty"`
	// Policy bundle files (plain or signed). Empty uses the built-in baseline.
	Policies []string `json:"policies,omitempty"`
	// Public keys that must have signed every policy; empty accepts unsigned policies.
	PolicyTrust []string `json:"policy_trust,omitempty"`
	Audit       *struct {
		Path  string `json:"path"`
		Key   string `json:"key,omitempty"`
		Actor string `json:"actor,omitempty"`
	} `json:"audit,omitempty"`
	// Environment variable holding comma-separated bearer tokens. Without tokens the service
	// only listens on loopback.
	TokensEnv string `json:"tokens_env,omitempty"`
	MaxBody   int64  `json:"max_body,omitempty"`
}

// ParseConfig decodes a config strictly.
func ParseConfig(b []byte) (*Config, error) {
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8088"
	}
	if c.TokensEnv == "" {
		c.TokensEnv = "CEG_TRAVELRULE_TOKENS"
	}
	if c.MaxBody == 0 {
		c.MaxBody = 1 << 20
	}
	return &c, nil
}

// Server holds the loaded policies and audit log.
type Server struct {
	e      *travelrule.Engine
	cfg    *Config
	log    *slog.Logger
	tokens [][]byte
	audit  *travelrule.AuditLog

	mu      sync.RWMutex
	bundles []json.RawMessage
	summary []PolicyInfo
	// Now is the clock for policy selection.
	Now func() time.Time
}

// PolicyInfo summarizes a loaded bundle.
type PolicyInfo struct {
	ID            string `json:"id"`
	Version       string `json:"version"`
	Hash          string `json:"hash"`
	EffectiveFrom string `json:"effective_from"`
	Source        string `json:"source"`
	Signed        bool   `json:"signed"`
}

// New loads policies and opens the audit log.
func New(ctx context.Context, e *travelrule.Engine, cfg *Config, log *slog.Logger) (*Server, error) {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s := &Server{e: e, cfg: cfg, log: log, Now: time.Now}
	for _, t := range strings.Split(os.Getenv(cfg.TokensEnv), ",") {
		if t = strings.TrimSpace(t); t != "" {
			s.tokens = append(s.tokens, []byte(t))
		}
	}
	if len(s.tokens) == 0 {
		host, _, err := net.SplitHostPort(cfg.Listen)
		if err != nil {
			return nil, fmt.Errorf("listen %q: %w", cfg.Listen, err)
		}
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, fmt.Errorf("no bearer tokens in $%s: refusing to listen on non-loopback %s", cfg.TokensEnv, cfg.Listen)
		}
	}
	if err := s.Reload(ctx); err != nil {
		return nil, err
	}
	if cfg.Audit != nil && cfg.Audit.Path != "" {
		var key json.RawMessage
		if cfg.Audit.Key != "" {
			b, err := os.ReadFile(cfg.Audit.Key)
			if err != nil {
				return nil, err
			}
			key = b
		}
		a, err := travelrule.OpenAuditLog(ctx, e, cfg.Audit.Path, key, cfg.Audit.Actor)
		if err != nil {
			return nil, err
		}
		s.audit = a
	}
	return s, nil
}

func trustStore(paths []string) (json.RawMessage, error) {
	keys := map[string]any{}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		var k struct {
			Kid    string `json:"kid"`
			Secret string `json:"secret"`
		}
		if err := json.Unmarshal(raw, &k); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if k.Secret != "" {
			return nil, fmt.Errorf("%s contains a secret key; trust stores take public keys only", p)
		}
		keys[k.Kid] = map[string]any{"key": json.RawMessage(raw), "name": p}
	}
	return json.Marshal(map[string]any{"keys": keys})
}

// Reload re-reads every policy, verifying signatures and lint; on any error the old set stays.
func (s *Server) Reload(ctx context.Context) error {
	var trust json.RawMessage
	if len(s.cfg.PolicyTrust) > 0 {
		t, err := trustStore(s.cfg.PolicyTrust)
		if err != nil {
			return err
		}
		trust = t
	}
	type src struct {
		name string
		raw  json.RawMessage
	}
	var srcs []src
	if len(s.cfg.Policies) == 0 {
		if trust != nil {
			return errors.New("policy_trust is set but no signed policies are configured")
		}
		b, err := s.e.Baseline(ctx)
		if err != nil {
			return err
		}
		srcs = append(srcs, src{"builtin:baseline", b})
	}
	for _, p := range s.cfg.Policies {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		srcs = append(srcs, src{p, b})
	}
	var bundles []json.RawMessage
	var infos []PolicyInfo
	for _, sr := range srcs {
		var probe struct {
			Bundle json.RawMessage `json:"bundle"`
		}
		if err := json.Unmarshal(sr.raw, &probe); err != nil {
			return fmt.Errorf("%s: %w", sr.name, err)
		}
		plain, signed := sr.raw, probe.Bundle != nil
		if signed {
			plain = probe.Bundle
			if trust != nil {
				ok, _, err := s.e.VerifyPolicy(ctx, sr.raw, trust)
				if err != nil {
					return fmt.Errorf("%s: %w", sr.name, err)
				}
				if !ok {
					return fmt.Errorf("%s: policy signature is not valid under policy_trust", sr.name)
				}
			}
		} else if trust != nil {
			return fmt.Errorf("%s: policy is not signed but policy_trust is set", sr.name)
		}
		lr, err := s.e.Lint(ctx, plain)
		if err != nil {
			return fmt.Errorf("%s: %w", sr.name, err)
		}
		for _, f := range lr.Findings {
			if f.Severity == "error" {
				return fmt.Errorf("%s: %s: %s", sr.name, f.Path, f.Message)
			}
		}
		var meta struct {
			EffectiveFrom string `json:"effective_from"`
		}
		_ = json.Unmarshal(plain, &meta)
		bundles = append(bundles, plain)
		infos = append(infos, PolicyInfo{ID: lr.ID, Version: lr.Version, Hash: lr.Hash, EffectiveFrom: meta.EffectiveFrom, Source: sr.name, Signed: signed})
	}
	s.mu.Lock()
	s.bundles, s.summary = bundles, infos
	s.mu.Unlock()
	s.log.Info("policies loaded", "count", len(infos))
	return nil
}

func (s *Server) authorized(r *http.Request) bool {
	if len(s.tokens) == 0 {
		return true
	}
	h := r.Header.Get("Authorization")
	tok, ok := strings.CutPrefix(h, "Bearer ")
	if !ok {
		return false
	}
	match := 0
	for _, t := range s.tokens {
		match |= subtle.ConstantTimeCompare([]byte(tok), t)
	}
	return match == 1
}

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]apiError{"error": {Code: code, Message: msg}})
}

func engineFail(w http.ResponseWriter, err error) {
	var we *wasmhost.Error
	if errors.As(err, &we) {
		fail(w, http.StatusUnprocessableEntity, we.Code, we.Message)
		return
	}
	fail(w, http.StatusInternalServerError, "internal", "internal error")
}

func (s *Server) decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

// Decide selects the policy in effect at t.At, decides and appends to the audit log.
func (s *Server) Decide(ctx context.Context, t travelrule.Transfer) (*travelrule.Decision, *travelrule.AuditRecord, error) {
	s.mu.RLock()
	bundles := s.bundles
	s.mu.RUnlock()
	b, err := s.e.Select(ctx, bundles, "", t.At)
	if err != nil {
		return nil, nil, err
	}
	if b == nil {
		return nil, nil, errNoPolicy
	}
	d, err := s.e.Decide(ctx, b, t, nil)
	if err != nil {
		return nil, nil, err
	}
	var rec *travelrule.AuditRecord
	if s.audit != nil {
		if rec, err = s.audit.Append(ctx, d); err != nil {
			return nil, nil, fmt.Errorf("audit: %w", err)
		}
	}
	return d, rec, nil
}

var errNoPolicy = errors.New("no policy is in effect at the transfer time")

// Handler returns the HTTP API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !s.authorized(r) {
				fail(w, http.StatusUnauthorized, "unauthorized", "missing or invalid bearer token")
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		n := len(s.bundles)
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "policies": n})
	})
	mux.HandleFunc("GET /v1/policies", auth(func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		defer s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{"policies": s.summary})
	}))
	mux.HandleFunc("GET /v1/policy", auth(func(w http.ResponseWriter, r *http.Request) {
		at := r.URL.Query().Get("at")
		if at == "" {
			at = s.Now().UTC().Format("2006-01-02T15:04:05Z")
		}
		s.mu.RLock()
		bundles := s.bundles
		s.mu.RUnlock()
		b, err := s.e.Select(r.Context(), bundles, "", at)
		if err != nil {
			engineFail(w, err)
			return
		}
		if b == nil {
			fail(w, http.StatusNotFound, "no_policy", errNoPolicy.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	mux.HandleFunc("POST /v1/policies/reload", auth(func(w http.ResponseWriter, r *http.Request) {
		if err := s.Reload(r.Context()); err != nil {
			fail(w, http.StatusUnprocessableEntity, "reload_failed", err.Error())
			return
		}
		s.mu.RLock()
		defer s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{"policies": s.summary})
	}))
	mux.HandleFunc("POST /v1/decide", auth(func(w http.ResponseWriter, r *http.Request) {
		var t travelrule.Transfer
		if !s.decode(w, r, &t) {
			return
		}
		d, rec, err := s.Decide(r.Context(), t)
		switch {
		case errors.Is(err, errNoPolicy):
			fail(w, http.StatusConflict, "no_policy", err.Error())
			return
		case err != nil:
			engineFail(w, err)
			return
		}
		s.log.Info("decision", "transfer", d.TransferID, "decision", d.Decision, "policy", d.Applied.PolicyVersion)
		writeJSON(w, http.StatusOK, map[string]any{"decision": d, "audit": rec})
	}))
	mux.HandleFunc("POST /v1/ivms101/validate", auth(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Payload json.RawMessage            `json:"payload"`
			Options travelrule.ValidateOptions `json:"options"`
		}
		if !s.decode(w, r, &in) {
			return
		}
		rep, err := s.e.ValidateIVMS101(r.Context(), in.Payload, in.Options)
		if err != nil {
			engineFail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rep)
	}))
	mux.HandleFunc("POST /v1/ivms101/redact", auth(func(w http.ResponseWriter, r *http.Request) {
		var in json.RawMessage
		if !s.decode(w, r, &in) {
			return
		}
		out, err := s.e.RedactIVMS101(r.Context(), in)
		if err != nil {
			engineFail(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(out)
	}))
	mux.HandleFunc("GET /v1/audit", auth(func(w http.ResponseWriter, r *http.Request) {
		if s.audit == nil {
			fail(w, http.StatusNotFound, "no_audit", "audit log is not configured")
			return
		}
		from, _ := strconv.Atoi(r.URL.Query().Get("from"))
		writeJSON(w, http.StatusOK, map[string]any{"records": s.audit.Records(from)})
	}))
	mux.HandleFunc("GET /v1/audit/verify", auth(func(w http.ResponseWriter, r *http.Request) {
		if s.audit == nil {
			fail(w, http.StatusNotFound, "no_audit", "audit log is not configured")
			return
		}
		rep, err := s.e.AuditVerify(r.Context(), s.audit.Records(0), nil)
		if err != nil {
			engineFail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rep)
	}))
	return mux
}

// ListenAndServe runs until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	srv := &http.Server{Addr: s.cfg.Listen, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	s.log.Info("travel rule policy service listening", "addr", s.cfg.Listen)
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(sctx)
	case err := <-errc:
		return err
	}
}
