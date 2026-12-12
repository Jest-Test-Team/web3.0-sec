package travelrule

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// AuditLog is an append-only JSONL file of hash-chained decision records. Opening verifies the
// existing chain and refuses a broken one.
type AuditLog struct {
	mu      sync.Mutex
	e       *Engine
	path    string
	key     json.RawMessage
	actor   string
	records []AuditRecord
	// Now is the clock (UTC RFC 3339 is derived from it).
	Now func() time.Time
}

// OpenAuditLog opens (or creates) the log. key (optional) signs each record.
func OpenAuditLog(ctx context.Context, e *Engine, path string, key json.RawMessage, actor string) (*AuditLog, error) {
	l := &AuditLog{e: e, path: path, key: key, actor: actor, Now: time.Now}
	f, err := os.Open(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
		for n := 1; sc.Scan(); n++ {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var r AuditRecord
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				return nil, fmt.Errorf("%s line %d: %w", path, n, err)
			}
			l.records = append(l.records, r)
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	rep, err := e.AuditVerify(ctx, l.records, nil)
	if err != nil {
		return nil, err
	}
	if !rep.OK {
		return nil, fmt.Errorf("audit log %s is broken: %s", path, strings.Join(rep.Problems, "; "))
	}
	return l, nil
}

// Append records a decision and fsyncs the file.
func (l *AuditLog) Append(ctx context.Context, d *Decision) (*AuditRecord, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var prev *AuditRecord
	if n := len(l.records); n > 0 {
		prev = &l.records[n-1]
	}
	r, err := l.e.AuditAppend(ctx, prev, d, l.Now().UTC().Format("2006-01-02T15:04:05Z"), l.actor, l.key)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	l.records = append(l.records, *r)
	return r, nil
}

// Records returns a copy of the records from index `from`.
func (l *AuditLog) Records(from int) []AuditRecord {
	l.mu.Lock()
	defer l.mu.Unlock()
	if from < 0 || from > len(l.records) {
		from = len(l.records)
	}
	return append([]AuditRecord(nil), l.records[from:]...)
}
