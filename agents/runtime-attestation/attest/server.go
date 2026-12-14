package attest

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ErrNoKeys is returned when a server would listen beyond loopback without API keys.
var ErrNoKeys = errors.New("refusing to serve on a non-loopback address without API keys")

// Server is an attestation verifier service. A relying party (wallet backend, signing
// orchestrator) asks for a nonce, the agent quotes over it, the service verifies.
//
//	POST /v1/nonce   → {"nonce": hex, "expires_at": RFC 3339}
//	POST /v1/verify  {"evidence": {...}, "nonce": hex} → verdict (nonces are single-use)
//	GET  /healthz
type Server struct {
	V      *Verifier
	Policy *Policy
	TTL    time.Duration
	Keys   [][32]byte // SHA-256 of accepted API keys; empty = no auth (loopback only)
	Log    *slog.Logger

	mu     sync.Mutex
	nonces map[string]time.Time
}

// MaxOutstandingNonces bounds memory.
const MaxOutstandingNonces = 100_000

// HashKeys hashes API keys for constant-time comparison.
func HashKeys(keys []string) [][32]byte {
	var out [][32]byte
	for _, k := range keys {
		if k = strings.TrimSpace(k); k != "" {
			out = append(out, sha256.Sum256([]byte(k)))
		}
	}
	return out
}

func (s *Server) authorized(r *http.Request) bool {
	if len(s.Keys) == 0 {
		return true
	}
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if tok == "" {
		tok = r.Header.Get("X-API-Key")
	}
	h := sha256.Sum256([]byte(tok))
	ok := 0
	for _, k := range s.Keys {
		ok |= subtle.ConstantTimeCompare(h[:], k[:])
	}
	return ok == 1 && tok != ""
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	if s.TTL == 0 {
		s.TTL = 5 * time.Minute
	}
	s.nonces = map[string]time.Time{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("POST /v1/nonce", func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			writeJSON(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		n, exp, err := s.issue()
		if err != nil {
			writeJSON(w, 503, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]string{"nonce": n, "expires_at": exp.UTC().Format(time.RFC3339)})
	})
	mux.HandleFunc("POST /v1/verify", func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			writeJSON(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		var req struct {
			Evidence *Evidence `json:"evidence"`
			Nonce    string    `json:"nonce"`
		}
		dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || req.Evidence == nil {
			writeJSON(w, 400, map[string]string{"error": "body must be {evidence, nonce}"})
			return
		}
		if !s.consume(req.Nonce) {
			writeJSON(w, 409, map[string]string{"error": "unknown, expired or already used nonce"})
			return
		}
		nonce, _ := hex.DecodeString(req.Nonce)
		v, err := s.V.Verify(r.Context(), req.Evidence, nonce, s.Policy)
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		if s.Log != nil {
			s.Log.Info("attestation", "host", req.Evidence.Host, "mode", req.Evidence.Mode, "trusted", v.Trusted, "failures", len(v.Failures))
		}
		writeJSON(w, 200, v)
	})
	return mux
}

func (s *Server) issue() (string, time.Time, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", time.Time{}, err
	}
	n := hex.EncodeToString(b)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.nonces) >= MaxOutstandingNonces {
		for k, exp := range s.nonces {
			if now.After(exp) {
				delete(s.nonces, k)
			}
		}
		if len(s.nonces) >= MaxOutstandingNonces {
			return "", time.Time{}, errors.New("too many outstanding nonces")
		}
	}
	exp := now.Add(s.TTL)
	s.nonces[n] = exp
	return n, exp, nil
}

func (s *Server) consume(n string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.nonces[strings.ToLower(n)]
	if ok {
		delete(s.nonces, strings.ToLower(n))
	}
	return ok && time.Now().Before(exp)
}

// Serve runs the server until ctx ends.
func Serve(ctx context.Context, addr string, s *Server) error {
	host := addr
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		host = addr[:i]
	}
	loop := host == "127.0.0.1" || host == "localhost" || host == "[::1]"
	if !loop && len(s.Keys) == 0 {
		return ErrNoKeys
	}
	srv := &http.Server{Addr: addr, Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() {
		<-ctx.Done()
		sh, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sh)
	}()
	err := srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
