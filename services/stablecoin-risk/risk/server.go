package risk

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// Handler serves GET /healthz and POST /v1/assess (body: Snapshot, returns Assessment).
// With keys set, /v1/assess requires "Authorization: Bearer <key>" or "X-API-Key".
func Handler(th Thresholds, keys []string) http.Handler {
	var hashes [][32]byte
	for _, k := range keys {
		if k = strings.TrimSpace(k); k != "" {
			hashes = append(hashes, sha256.Sum256([]byte(k)))
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { reply(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("POST /v1/assess", func(w http.ResponseWriter, r *http.Request) {
		if len(hashes) > 0 && !authorized(r, hashes) {
			reply(w, 401, map[string]any{"error": map[string]string{"code": "unauthorized"}})
			return
		}
		var s Snapshot
		dec := json.NewDecoder(io.LimitReader(r.Body, 8<<20))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&s); err != nil {
			reply(w, 400, map[string]any{"error": map[string]string{"code": "invalid_body", "message": err.Error()}})
			return
		}
		a, err := Assess(s, th)
		if err != nil {
			reply(w, 400, map[string]any{"error": map[string]string{"code": "invalid_snapshot", "message": err.Error()}})
			return
		}
		reply(w, 200, a)
	})
	return mux
}

func authorized(r *http.Request, allowed [][32]byte) bool {
	k := r.Header.Get("X-API-Key")
	if a := r.Header.Get("Authorization"); strings.HasPrefix(a, "Bearer ") {
		k = strings.TrimPrefix(a, "Bearer ")
	}
	if k == "" {
		return false
	}
	h := sha256.Sum256([]byte(k))
	ok := 0
	for _, a := range allowed {
		ok |= subtle.ConstantTimeCompare(h[:], a[:])
	}
	return ok == 1
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
