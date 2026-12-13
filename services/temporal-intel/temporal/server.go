package temporal

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// ServerConfig configures the HTTP API.
type ServerConfig struct {
	Engine *Engine
	// ReadKeys may query; WriteKeys may query and ingest. With no keys at all the API is open
	// (only acceptable on loopback; the CLI refuses a public listener without keys).
	ReadKeys, WriteKeys []string
	// MaxIngest caps the records in one POST (default 10 000).
	MaxIngest int
}

// Handler serves:
//
//	GET  /healthz
//	GET  /v1/labels/{chain}/{address}?as_of=T[&known_at=T]
//	GET  /v1/labels/{chain}/{address}/history
//	POST /v1/labels            body: JSON array of records (stamped with server time)
func Handler(c ServerConfig) http.Handler {
	if c.MaxIngest == 0 {
		c.MaxIngest = 10000
	}
	read := hashes(append(append([]string{}, c.ReadKeys...), c.WriteKeys...))
	write := hashes(c.WriteKeys)
	open := len(read) == 0
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /v1/labels/{chain}/{address}", func(w http.ResponseWriter, r *http.Request) {
		if !open && !authorized(r, read) {
			writeErr(w, 401, "unauthorized", "missing or invalid API key")
			return
		}
		q := r.URL.Query()
		asOf, err := ParseTime(q.Get("as_of"))
		if err != nil {
			writeErr(w, 400, "invalid_as_of", err.Error())
			return
		}
		var knownAt time.Time
		if s := q.Get("known_at"); s != "" {
			if knownAt, err = ParseTime(s); err != nil {
				writeErr(w, 400, "invalid_known_at", err.Error())
				return
			}
		}
		res, err := c.Engine.LabelsAsOf(r.Context(), r.PathValue("chain"), r.PathValue("address"), asOf, knownAt)
		if err != nil {
			writeErr(w, 500, "store_error", err.Error())
			return
		}
		writeJSON(w, 200, res)
	})
	mux.HandleFunc("GET /v1/labels/{chain}/{address}/history", func(w http.ResponseWriter, r *http.Request) {
		if !open && !authorized(r, read) {
			writeErr(w, 401, "unauthorized", "missing or invalid API key")
			return
		}
		chain, addr := Normalize(r.PathValue("chain"), r.PathValue("address"))
		h, err := c.Engine.Store.History(r.Context(), chain, addr)
		if err != nil {
			writeErr(w, 500, "store_error", err.Error())
			return
		}
		if h == nil {
			h = []Record{}
		}
		writeJSON(w, 200, map[string]any{"chain": chain, "address": addr, "records": h})
	})
	mux.HandleFunc("POST /v1/labels", func(w http.ResponseWriter, r *http.Request) {
		if !open && !authorized(r, write) {
			writeErr(w, 401, "unauthorized", "ingest needs a write API key")
			return
		}
		var rs []Record
		dec := json.NewDecoder(io.LimitReader(r.Body, 32<<20))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rs); err != nil {
			writeErr(w, 400, "invalid_body", err.Error())
			return
		}
		if len(rs) > c.MaxIngest {
			writeErr(w, 413, "too_many_records", "split the batch")
			return
		}
		// The HTTP API never accepts a caller-chosen recorded_at: history cannot be rewritten.
		rs, err := Prepare(rs, IngestOptions{Now: c.Engine.Now})
		if err != nil {
			writeErr(w, 400, "invalid_record", err.Error())
			return
		}
		if err := c.Engine.Store.Append(r.Context(), rs); err != nil {
			writeErr(w, 500, "store_error", err.Error())
			return
		}
		writeJSON(w, 201, map[string]any{"ingested": len(rs)})
	})
	return mux
}

func hashes(keys []string) [][32]byte {
	var out [][32]byte
	for _, k := range keys {
		if k = strings.TrimSpace(k); k != "" {
			out = append(out, sha256.Sum256([]byte(k)))
		}
	}
	return out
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

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, kind, msg string) {
	writeJSON(w, code, map[string]any{"error": map[string]string{"code": kind, "message": msg}})
}

// ErrNoKeys is returned when a non-loopback listener would be started without API keys.
var ErrNoKeys = errors.New("refusing to listen on a non-loopback address without API keys (-read-key/-write-key or CEG_TEMPORAL_*_KEYS)")
