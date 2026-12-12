// Package declog is the payment firewall's decision log: append-only JSON lines, each record
// hash-chained to the previous one and signed with a go/signing key (ML-DSA-65+Ed25519 composite by
// default), so deleted, reordered or edited decisions are detected offline.
package declog

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/signing"
)

// Domain separates decision-log signatures from every other signature made with the same key.
const Domain = "ceg-payment-gateway/decision-log/v1"

// Genesis is the prev hash of the first record.
const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// Record is one logged decision.
type Record struct {
	Seq   uint64              `json:"seq"`
	Time  string              `json:"time"`
	Prev  string              `json:"prev"`
	Entry json.RawMessage     `json:"entry"`
	Hash  string              `json:"hash"`
	Sigs  []signing.Signature `json:"sigs,omitempty"`
}

func digest(seq uint64, ts, prev string, entry json.RawMessage) string {
	b, _ := json.Marshal(struct {
		Seq   uint64          `json:"seq"`
		Time  string          `json:"time"`
		Prev  string          `json:"prev"`
		Entry json.RawMessage `json:"entry"`
	}{seq, ts, prev, entry})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Log appends signed records to a writer (usually a file). Safe for concurrent use.
type Log struct {
	mu     sync.Mutex
	s      *signing.Signer
	key    signing.KeyFile
	w      io.Writer
	f      *os.File
	seq    uint64
	prev   string
	tail   []Record // recent records kept for the API
	maxRec int
	Now    func() time.Time
}

// Open opens (or creates, 0600) a log file, verifying its existing chain to find the head. A
// broken chain is refused: the operator must investigate rather than append after tampering.
func Open(ctx context.Context, s *signing.Signer, key signing.KeyFile, path string) (*Log, error) {
	l := &Log{s: s, key: key, prev: Genesis, maxRec: 1000, Now: time.Now}
	if path == "" {
		l.w = io.Discard
		return l, nil
	}
	if b, err := os.ReadFile(path); err == nil {
		recs, err := Parse(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		if err := CheckChain(recs); err != nil {
			return nil, fmt.Errorf("declog: %s: %w", path, err)
		}
		if n := len(recs); n > 0 {
			l.seq, l.prev = recs[n-1].Seq+1, recs[n-1].Hash
			l.tail = recs[max(0, n-l.maxRec):]
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	l.f, l.w = f, f
	return l, nil
}

// Append signs and writes one entry.
func (l *Log) Append(ctx context.Context, entry any) (*Record, error) {
	raw, err := json.Marshal(entry)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	r := Record{Seq: l.seq, Time: l.Now().UTC().Format(time.RFC3339Nano), Prev: l.prev, Entry: buf.Bytes()}
	r.Hash = digest(r.Seq, r.Time, r.Prev, r.Entry)
	if l.key.Secret != "" {
		h, _ := hex.DecodeString(r.Hash)
		sig, err := l.s.Sign(ctx, l.key, Domain, h)
		if err != nil {
			return nil, fmt.Errorf("declog: sign: %w", err)
		}
		r.Sigs = []signing.Signature{sig}
	}
	line, _ := json.Marshal(r)
	if _, err := l.w.Write(append(line, '\n')); err != nil {
		return nil, fmt.Errorf("declog: write: %w", err)
	}
	if l.f != nil {
		if err := l.f.Sync(); err != nil {
			return nil, fmt.Errorf("declog: sync: %w", err)
		}
	}
	l.seq++
	l.prev = r.Hash
	l.tail = append(l.tail, r)
	if len(l.tail) > l.maxRec {
		l.tail = l.tail[len(l.tail)-l.maxRec:]
	}
	return &r, nil
}

// Recent returns up to n of the latest records.
func (l *Log) Recent(n int) []Record {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n <= 0 || n > len(l.tail) {
		n = len(l.tail)
	}
	return append([]Record(nil), l.tail[len(l.tail)-n:]...)
}

// Head returns the next sequence number and the last hash.
func (l *Log) Head() (uint64, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq, l.prev
}

// Close closes the file.
func (l *Log) Close() error {
	if l.f != nil {
		return l.f.Close()
	}
	return nil
}

// Parse reads JSON-lines records.
func Parse(r io.Reader) ([]Record, error) {
	var out []Record
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for n := 1; sc.Scan(); n++ {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			return nil, fmt.Errorf("declog: line %d: %w", n, err)
		}
		out = append(out, rec)
	}
	return out, sc.Err()
}

// CheckChain verifies sequence numbers, links and hashes (not signatures).
func CheckChain(recs []Record) error {
	prev := Genesis
	for i, r := range recs {
		if r.Seq != uint64(i) {
			return fmt.Errorf("record %d has seq %d (deleted or reordered records)", i, r.Seq)
		}
		if r.Prev != prev {
			return fmt.Errorf("record %d does not link to the previous record", i)
		}
		if digest(r.Seq, r.Time, r.Prev, r.Entry) != r.Hash {
			return fmt.Errorf("record %d hash mismatch (edited)", i)
		}
		prev = r.Hash
	}
	return nil
}

// Report is the outcome of a full verification.
type Report struct {
	OK       bool   `json:"ok"`
	Records  int    `json:"records"`
	Head     string `json:"head,omitempty"`
	Error    string `json:"error,omitempty"`
	BadIndex int    `json:"bad_index,omitempty"`
}

// Verify checks the chain and every record's signatures against trust under policy (nil policy:
// one valid signature).
func Verify(ctx context.Context, s *signing.Signer, recs []Record, trust *signing.TrustStore, policy *signing.VerifyPolicy) (*Report, error) {
	rep := &Report{Records: len(recs)}
	if err := CheckChain(recs); err != nil {
		rep.Error = err.Error()
		return rep, nil
	}
	for i, r := range recs {
		h, _ := hex.DecodeString(r.Hash)
		vr, err := s.Verify(ctx, trust, Domain, h, r.Sigs, policy)
		if err != nil {
			return nil, err
		}
		if !vr.OK {
			rep.Error, rep.BadIndex = fmt.Sprintf("record %d: signature check failed %v", i, vr.PolicyFailures), i
			return rep, nil
		}
	}
	rep.OK = true
	if n := len(recs); n > 0 {
		rep.Head = recs[n-1].Hash
	}
	return rep, nil
}
