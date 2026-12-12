// Package service is the payment gateway's HTTP API. Agents authenticate with bearer tokens that
// map to an agent id; the gateway pays x402 challenges for them (POST /v1/fetch) or signs payments
// they forward (POST /v1/evaluate, /v1/settle). Owners approve step-ups with a passkey at
// /approve/{id}; admins register passkeys and read the signed decision log.
package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/firewall"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/stepup"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/store"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/x402"
)

// Config is the service configuration: the firewall plus listener and authentication.
type Config struct {
	firewall.Config
	Listen string `json:"listen,omitempty"`
	// Environment variable with "agent:token,agent:token" pairs.
	TokensEnv string `json:"tokens_env,omitempty"`
	// Environment variable with comma-separated admin tokens.
	AdminTokensEnv string `json:"admin_tokens_env,omitempty"`
	MaxBody        int64  `json:"max_body,omitempty"`
}

// ParseConfig decodes a service configuration strictly.
func ParseConfig(b []byte) (*Config, error) {
	var c Config
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8402"
	}
	if c.TokensEnv == "" {
		c.TokensEnv = "CEG_PAYMENT_GATEWAY_TOKENS"
	}
	if c.AdminTokensEnv == "" {
		c.AdminTokensEnv = "CEG_PAYMENT_GATEWAY_ADMIN_TOKENS"
	}
	if c.MaxBody == 0 {
		c.MaxBody = 4 << 20
	}
	return &c, c.Config.Normalize()
}

// Server is the HTTP API.
type Server struct {
	fw     *firewall.Firewall
	cfg    *Config
	log    *slog.Logger
	agents map[[32]byte]string
	admins [][32]byte
	recon  firewall.AuthorizationChecker // nil: reconciliation not configured
}

//go:embed approve.html
var assets embed.FS

// New builds the server; tokens come from the environment.
func New(fw *firewall.Firewall, cfg *Config, log *slog.Logger) (*Server, error) {
	s := &Server{fw: fw, cfg: cfg, log: log, agents: map[[32]byte]string{}}
	for _, pair := range strings.Split(os.Getenv(cfg.TokensEnv), ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		agent, tok, ok := strings.Cut(pair, ":")
		if !ok || len(tok) < 16 || fw.Agent(agent) == nil {
			return nil, fmt.Errorf("service: %s: entry for %q is not agent:token (token >= 16 chars, known agent)", cfg.TokensEnv, agent)
		}
		s.agents[sha256.Sum256([]byte(tok))] = agent
	}
	for _, tok := range strings.Split(os.Getenv(cfg.AdminTokensEnv), ",") {
		if tok = strings.TrimSpace(tok); tok != "" {
			if len(tok) < 16 {
				return nil, errors.New("service: admin tokens must be at least 16 characters")
			}
			s.admins = append(s.admins, sha256.Sum256([]byte(tok)))
		}
	}
	if rc := cfg.Reconcile; rc != nil {
		c, err := firewall.RPCCheckerFromEnv(rc.RPCEnv)
		if err != nil {
			return nil, err
		}
		s.recon = c
	}
	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); (ip == nil || !ip.IsLoopback()) && host != "localhost" && len(s.agents) == 0 {
		return nil, fmt.Errorf("service: refusing to listen on %s without agent tokens (%s)", cfg.Listen, cfg.TokensEnv)
	}
	if len(s.agents) == 0 {
		log.Warn("no agent tokens configured: every loopback caller may act as any agent via X-Agent-ID")
	}
	return s, nil
}

func (s *Server) agent(r *http.Request) (string, bool) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if len(s.agents) == 0 {
		a := r.Header.Get("X-Agent-ID")
		return a, s.fw.Agent(a) != nil
	}
	if !ok {
		return "", false
	}
	h := sha256.Sum256([]byte(tok))
	for k, a := range s.agents {
		if subtle.ConstantTimeCompare(k[:], h[:]) == 1 {
			return a, true
		}
	}
	return "", false
}

func (s *Server) admin(r *http.Request) bool {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return false
	}
	h := sha256.Sum256([]byte(tok))
	found := 0
	for _, k := range s.admins {
		found |= subtle.ConstantTimeCompare(k[:], h[:])
	}
	return found == 1
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"error": code, "message": msg})
}

func (s *Server) decode(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, s.cfg.MaxBody))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err.Error())
		return false
	}
	return true
}

// Handler returns the routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("POST /v1/fetch", s.withAgent(s.fetch))
	mux.HandleFunc("POST /v1/evaluate", s.withAgent(s.evaluate))
	mux.HandleFunc("POST /v1/settle", s.withAgent(s.settle))
	mux.HandleFunc("GET /v1/payments/{id}", s.withAgent(s.payment))
	mux.HandleFunc("GET /v1/budget", s.withAgent(s.budget))
	mux.HandleFunc("GET /v1/stepup/{id}", s.stepStatus)
	mux.HandleFunc("POST /v1/stepup/{id}/options", s.stepOptions)
	mux.HandleFunc("POST /v1/stepup/{id}/finish", s.stepFinish)
	mux.HandleFunc("GET /approve/{id}", s.approvePage)
	mux.HandleFunc("POST /v1/admin/passkeys/{owner}", s.withAdmin(s.passkeyBegin))
	mux.HandleFunc("POST /v1/admin/passkeys/{owner}/{reg}", s.withAdmin(s.passkeyFinish))
	mux.HandleFunc("GET /v1/admin/log", s.withAdmin(s.logTail))
	mux.HandleFunc("POST /v1/admin/reconcile", s.withAdmin(s.reconcileNow))
	return securityHeaders(mux)
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		h.ServeHTTP(w, r)
	})
}

type agentHandler func(w http.ResponseWriter, r *http.Request, agent string)

func (s *Server) withAgent(h agentHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, ok := s.agent(r)
		if !ok {
			fail(w, http.StatusUnauthorized, "unauthorized", "agent bearer token required")
			return
		}
		h(w, r, a)
	}
}

func (s *Server) withAdmin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.admin(r) {
			fail(w, http.StatusUnauthorized, "unauthorized", "admin bearer token required")
			return
		}
		h(w, r)
	}
}

// FetchBody is POST /v1/fetch.
type FetchBody struct {
	Method         string                   `json:"method,omitempty"`
	URL            string                   `json:"url"`
	Header         http.Header              `json:"header,omitempty"`
	Body           []byte                   `json:"body,omitempty"` // base64 in JSON
	Purpose        string                   `json:"purpose,omitempty"`
	Intent         *firewall.DeclaredIntent `json:"intent,omitempty"`
	Mandate        string                   `json:"mandate,omitempty"`
	StepUpID       string                   `json:"step_up_id,omitempty"`
	IdempotencyKey string                   `json:"idempotency_key,omitempty"`
}

func (s *Server) fetch(w http.ResponseWriter, r *http.Request, agent string) {
	var b FetchBody
	if !s.decode(w, r, &b) {
		return
	}
	if b.IdempotencyKey == "" {
		b.IdempotencyKey = r.Header.Get("Idempotency-Key")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	res, err := s.fw.Fetch(ctx, firewall.FetchRequest{Agent: agent, Method: b.Method, URL: b.URL, Header: b.Header, Body: b.Body,
		Purpose: b.Purpose, Intent: b.Intent, Mandate: b.Mandate, StepUpID: b.StepUpID, IdempotencyKey: b.IdempotencyKey})
	if err != nil {
		fail(w, http.StatusBadGateway, "fetch_failed", err.Error())
		return
	}
	res.Header = firewall.SanitizeHeader(res.Header)
	if res.Decision != nil {
		res.Decision.Value = ""
	}
	s.audit(agent, "fetch", res.Decision)
	writeJSON(w, 200, res)
}

// EvaluateBody is POST /v1/evaluate. Give the challenge as a decoded object, the raw
// PAYMENT-REQUIRED header value, or a v1 402 body.
type EvaluateBody struct {
	Challenge       *x402.PaymentRequired    `json:"challenge,omitempty"`
	PaymentRequired string                   `json:"payment_required,omitempty"`
	Body402         json.RawMessage          `json:"body_402,omitempty"`
	URL             string                   `json:"url"`
	Purpose         string                   `json:"purpose,omitempty"`
	Intent          *firewall.DeclaredIntent `json:"intent,omitempty"`
	Mandate         string                   `json:"mandate,omitempty"`
	StepUpID        string                   `json:"step_up_id,omitempty"`
	IdempotencyKey  string                   `json:"idempotency_key,omitempty"`
	DryRun          bool                     `json:"dry_run,omitempty"`
}

func (s *Server) evaluate(w http.ResponseWriter, r *http.Request, agent string) {
	var b EvaluateBody
	if !s.decode(w, r, &b) {
		return
	}
	ch := b.Challenge
	if ch == nil {
		h := http.Header{}
		if b.PaymentRequired != "" {
			h.Set(x402.HeaderPaymentRequired, b.PaymentRequired)
		}
		var err error
		if ch, err = x402.ParseResponse(h, b.Body402); err != nil {
			fail(w, http.StatusBadRequest, x402.ErrInvalidPaymentRequirement, err.Error())
			return
		}
	}
	if b.IdempotencyKey == "" {
		b.IdempotencyKey = r.Header.Get("Idempotency-Key")
	}
	d, err := s.fw.Evaluate(r.Context(), firewall.Request{Agent: agent, IdempotencyKey: b.IdempotencyKey, Challenge: ch, URL: b.URL,
		Purpose: b.Purpose, Intent: b.Intent, Mandate: b.Mandate, StepUpID: b.StepUpID, DryRun: b.DryRun})
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	s.audit(agent, "evaluate", d)
	status := 200
	if d.Outcome == firewall.Denied {
		status = http.StatusForbidden
	} else if d.Outcome == firewall.StepUpRequired {
		status = http.StatusAccepted
	}
	writeJSON(w, status, d)
}

// SettleBody is POST /v1/settle.
type SettleBody struct {
	PaymentID       string `json:"payment_id"`
	PaymentResponse string `json:"payment_response,omitempty"` // PAYMENT-RESPONSE header value
	Status          int    `json:"status"`                     // HTTP status of the paid request
}

func (s *Server) settle(w http.ResponseWriter, r *http.Request, agent string) {
	var b SettleBody
	if !s.decode(w, r, &b) {
		return
	}
	var st *x402.SettlementResponse
	if b.PaymentResponse != "" {
		h := http.Header{}
		h.Set(x402.HeaderPaymentResponse, b.PaymentResponse)
		var err error
		if st, err = x402.ParseSettlement(h); err != nil {
			fail(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
	}
	err := s.fw.Settle(r.Context(), agent, b.PaymentID, st, b.Status)
	switch {
	case errors.Is(err, store.ErrNotFound):
		fail(w, http.StatusNotFound, "not_found", "no such payment for this agent")
	case errors.Is(err, store.ErrState):
		fail(w, http.StatusConflict, "not_pending", "payment already settled or released")
	case err != nil:
		fail(w, http.StatusInternalServerError, "internal", err.Error())
	default:
		rec, _ := s.fw.Store().Get(r.Context(), agent, "", b.PaymentID)
		writeJSON(w, 200, map[string]any{"payment_id": b.PaymentID, "status": rec.Status})
	}
}

func (s *Server) payment(w http.ResponseWriter, r *http.Request, agent string) {
	rec, err := s.fw.Store().Get(r.Context(), agent, "", r.PathValue("id"))
	if err != nil {
		fail(w, http.StatusNotFound, "not_found", "no such payment for this agent")
		return
	}
	var d firewall.Decision
	json.Unmarshal(rec.Result, &d)
	d.Value = ""
	writeJSON(w, 200, map[string]any{"id": rec.ID, "status": rec.Status, "amount": rec.Amount.String(), "created_at": rec.CreatedAt, "decision": d})
}

func (s *Server) budget(w http.ResponseWriter, r *http.Request, agent string) {
	a := s.fw.Agent(agent)
	now := s.fw.Now()
	since := time.Unix(now.Unix()/a.WindowSeconds*a.WindowSeconds, 0).UTC()
	out := []map[string]any{}
	for _, as := range a.Assets {
		used, n, err := s.fw.Store().Usage(r.Context(), "asset:"+a.ID+":"+as.Network+"/"+strings.ToLower(as.Asset), since)
		if err != nil {
			fail(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		out = append(out, map[string]any{"network": as.Network, "asset": as.Asset, "symbol": as.Symbol, "decimals": as.Decimals,
			"used": used.String(), "payments": n, "window_max": as.WindowMax, "per_payment_max": as.PerPaymentMax, "window_start": since})
	}
	writeJSON(w, 200, map[string]any{"agent": agent, "window_seconds": a.WindowSeconds, "assets": out})
}

func (s *Server) stepManager(w http.ResponseWriter) *stepup.Manager {
	m := s.fw.StepUpManager()
	if m == nil {
		fail(w, http.StatusNotFound, "not_configured", "passkey step-up is not configured")
	}
	return m
}

func (s *Server) stepStatus(w http.ResponseWriter, r *http.Request) {
	if m := s.stepManager(w); m != nil {
		c, err := m.Status(r.PathValue("id"))
		if err != nil {
			fail(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		writeJSON(w, 200, c)
	}
}

func (s *Server) stepOptions(w http.ResponseWriter, r *http.Request) {
	if m := s.stepManager(w); m != nil {
		opts, c, err := m.Options(r.PathValue("id"))
		if err != nil {
			fail(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"options": opts, "summary": c.Summary, "expires_at": c.ExpiresAt})
	}
}

func (s *Server) stepFinish(w http.ResponseWriter, r *http.Request) {
	if m := s.stepManager(w); m != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if err := m.Finish(r.PathValue("id"), r); err != nil {
			fail(w, http.StatusBadRequest, "not_approved", err.Error())
			return
		}
		s.log.Info("step-up approved", "id", r.PathValue("id"))
		writeJSON(w, 200, map[string]any{"approved": true})
	}
}

func (s *Server) approvePage(w http.ResponseWriter, r *http.Request) {
	b, _ := assets.ReadFile("approve.html")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Write(b)
}

func (s *Server) passkeyBegin(w http.ResponseWriter, r *http.Request) {
	if m := s.stepManager(w); m != nil {
		id, cc, err := m.BeginRegistration(r.PathValue("owner"))
		if err != nil {
			fail(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"registration_id": id, "options": cc})
	}
}

func (s *Server) passkeyFinish(w http.ResponseWriter, r *http.Request) {
	if m := s.stepManager(w); m != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if err := m.FinishRegistration(r.PathValue("reg"), r); err != nil {
			fail(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"registered": true, "owner": r.PathValue("owner")})
	}
}

func (s *Server) logTail(w http.ResponseWriter, r *http.Request) {
	l := s.fw.Log()
	if l == nil {
		fail(w, http.StatusNotFound, "not_configured", "decision log is not configured")
		return
	}
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	seq, head := l.Head()
	writeJSON(w, 200, map[string]any{"next_seq": seq, "head": head, "records": l.Recent(min(max(n, 1), 1000))})
}

// reconcileNow runs one reconciliation pass of payments whose outcome is unknown.
func (s *Server) reconcileNow(w http.ResponseWriter, r *http.Request) {
	if s.recon == nil {
		fail(w, http.StatusNotFound, "not_configured", "reconcile is not configured")
		return
	}
	rep, err := s.fw.Reconcile(r.Context(), s.recon, time.Duration(s.cfg.Reconcile.GraceSeconds)*time.Second)
	if err != nil {
		fail(w, http.StatusBadGateway, "reconcile_failed", err.Error())
		return
	}
	writeJSON(w, 200, rep)
}

func (s *Server) reconcileLoop(ctx context.Context) {
	rc := s.cfg.Reconcile
	t := time.NewTicker(time.Duration(rc.IntervalSeconds) * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		rep, err := s.fw.Reconcile(ctx, s.recon, time.Duration(rc.GraceSeconds)*time.Second)
		switch {
		case err != nil:
			s.log.Warn("reconcile failed", "err", err)
		case len(rep.Settled)+len(rep.Released)+len(rep.Errors) > 0:
			s.log.Info("reconciled payments", "settled", len(rep.Settled), "released", len(rep.Released), "pending", len(rep.Pending), "errors", rep.Errors)
		}
	}
}

func (s *Server) audit(agent, op string, d *firewall.Decision) {
	if d == nil {
		return
	}
	codes := make([]string, 0, len(d.Reasons))
	for _, r := range d.Reasons {
		codes = append(codes, r.Code)
	}
	s.log.Info("payment decision", "agent", agent, "op", op, "outcome", d.Outcome, "payment_id", d.PaymentID, "reasons", codes)
}

// Serve runs the server until ctx ends.
func (s *Server) Serve(ctx context.Context) error {
	srv := &http.Server{Addr: s.cfg.Listen, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 120 * time.Second, IdleTimeout: 120 * time.Second}
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	s.log.Info("payment gateway listening", "addr", ln.Addr().String())
	if s.recon != nil {
		go s.reconcileLoop(ctx)
	}
	go func() {
		<-ctx.Done()
		sc, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(sc)
	}()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
