// Package temporal is the Temporal Intelligence Engine (N4): a bitemporal, append-only store of
// address labels. Every record has a valid time (when the label was true in the world:
// valid_from..valid_to) and a transaction time (recorded_at: when this system learned it).
//
// A query "as of T" returns only labels that were both valid at T and recorded at or before T, so
// investigations and backtests cannot see information that was not yet known (no look-ahead
// bias). A later correction is a new record with the same key and a later recorded_at; it
// supersedes the earlier one only for queries whose known-at time is after the correction.
package temporal

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
)

// Record is one immutable label assertion.
type Record struct {
	Chain      string     `json:"chain"`
	Address    string     `json:"address"`
	Name       string     `json:"name"`
	Category   string     `json:"category"`
	Entity     *string    `json:"entity,omitempty"`
	Version    *string    `json:"version,omitempty"`
	Source     string     `json:"source"`
	ValidFrom  time.Time  `json:"valid_from"`
	ValidTo    *time.Time `json:"valid_to,omitempty"`
	RecordedAt time.Time  `json:"recorded_at"`
	// Retracted marks a correction that withdraws the label (it was never true).
	Retracted bool `json:"retracted,omitempty"`
	// Backfilled marks a record imported with a historical recorded_at (see IngestOptions).
	Backfilled bool `json:"backfilled,omitempty"`
}

// key identifies the assertion that later corrections supersede.
func (r Record) key() string {
	return r.Chain + "\x00" + r.Address + "\x00" + r.Source + "\x00" + r.Name + "\x00" + r.ValidFrom.UTC().Format(time.RFC3339Nano)
}

// LabelAt is a label in a query result, in the shape the investigation MCP (H5) expects.
type LabelAt struct {
	t.Label
	Source     string     `json:"source"`
	ValidFrom  time.Time  `json:"valid_from"`
	ValidTo    *time.Time `json:"valid_to"`
	RecordedAt time.Time  `json:"recorded_at"`
}

// LabelsAsOf is the response of GET /v1/labels/{chain}/{address}?as_of=.
type LabelsAsOf struct {
	Subject t.Address `json:"subject"`
	AsOf    string    `json:"as_of"`
	KnownAt string    `json:"known_at"`
	Labels  []LabelAt `json:"labels"`
	Source  string    `json:"source"`
}

// Store persists records. Implementations must be safe for concurrent use.
type Store interface {
	Append(ctx context.Context, rs []Record) error
	// History returns every record for the address, in recorded_at order.
	History(ctx context.Context, chain, address string) ([]Record, error)
	Close() error
}

// Errors returned for invalid input.
var (
	ErrInvalid = errors.New("invalid record")
	ErrFuture  = errors.New("recorded_at is in the future")
)

// Normalize lower-cases the chain and EVM hex addresses so lookups are stable.
func Normalize(chain, address string) (string, string) {
	chain = strings.ToLower(strings.TrimSpace(chain))
	address = strings.TrimSpace(address)
	if strings.HasPrefix(address, "0x") || strings.HasPrefix(address, "0X") {
		address = strings.ToLower(address)
	}
	return chain, address
}

// IngestOptions control how records are stamped.
type IngestOptions struct {
	// Now is the transaction-time clock (default time.Now).
	Now func() time.Time
	// AllowBackfill keeps a caller-supplied recorded_at (not in the future) and marks the record
	// backfilled. Without it every record is stamped with Now, so nobody can rewrite history.
	AllowBackfill bool
}

// Prepare validates and stamps records before they are appended.
func Prepare(rs []Record, o IngestOptions) ([]Record, error) {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	ts := now().UTC()
	out := make([]Record, 0, len(rs))
	for i, r := range rs {
		r.Chain, r.Address = Normalize(r.Chain, r.Address)
		r.Name = strings.TrimSpace(r.Name)
		if r.Source == "" {
			r.Source = "unknown"
		}
		if r.Category == "" {
			r.Category = "other"
		}
		if r.Chain == "" || r.Address == "" || r.Name == "" || r.ValidFrom.IsZero() {
			return nil, fmt.Errorf("%w %d: chain, address, name and valid_from are required", ErrInvalid, i)
		}
		if r.ValidTo != nil && !r.ValidTo.After(r.ValidFrom) {
			return nil, fmt.Errorf("%w %d: valid_to must be after valid_from", ErrInvalid, i)
		}
		r.ValidFrom = r.ValidFrom.UTC()
		if r.ValidTo != nil {
			v := r.ValidTo.UTC()
			r.ValidTo = &v
		}
		switch {
		case o.AllowBackfill && !r.RecordedAt.IsZero():
			if r.RecordedAt.After(ts) {
				return nil, fmt.Errorf("record %d: %w", i, ErrFuture)
			}
			r.RecordedAt = r.RecordedAt.UTC()
			r.Backfilled = true
		default:
			r.RecordedAt = ts
			r.Backfilled = false
		}
		out = append(out, r)
	}
	return out, nil
}

// Resolve evaluates history at valid time asOf with knowledge cut-off knownAt.
func Resolve(history []Record, asOf, knownAt time.Time) []LabelAt {
	latest := map[string]Record{}
	for _, r := range history {
		if r.RecordedAt.After(knownAt) {
			continue
		}
		if cur, ok := latest[r.key()]; !ok || !r.RecordedAt.Before(cur.RecordedAt) {
			latest[r.key()] = r
		}
	}
	out := []LabelAt{}
	for _, r := range latest {
		if r.Retracted || r.ValidFrom.After(asOf) || (r.ValidTo != nil && !r.ValidTo.After(asOf)) {
			continue
		}
		out = append(out, LabelAt{
			Label:  t.Label{Name: r.Name, Category: r.Category, Entity: r.Entity, Version: r.Version},
			Source: r.Source, ValidFrom: r.ValidFrom, ValidTo: r.ValidTo, RecordedAt: r.RecordedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return out[i].ValidFrom.Before(out[j].ValidFrom)
	})
	return out
}

// Engine answers as-of queries over a store.
type Engine struct {
	Store Store
	Now   func() time.Time
}

// LabelsAsOf answers a query. knownAt defaults to asOf; it may never be later than now, and a
// knownAt after asOf is allowed only when explicitly requested (hindsight analysis).
func (e *Engine) LabelsAsOf(ctx context.Context, chain, address string, asOf, knownAt time.Time) (*LabelsAsOf, error) {
	now := time.Now
	if e.Now != nil {
		now = e.Now
	}
	if knownAt.IsZero() {
		knownAt = asOf
	}
	if n := now().UTC(); knownAt.After(n) {
		knownAt = n
	}
	chain, address = Normalize(chain, address)
	h, err := e.Store.History(ctx, chain, address)
	if err != nil {
		return nil, err
	}
	return &LabelsAsOf{
		Subject: t.Address{Chain: t.Chain(chain), Address: address},
		AsOf:    asOf.UTC().Format(time.RFC3339), KnownAt: knownAt.UTC().Format(time.RFC3339),
		Labels: Resolve(h, asOf.UTC(), knownAt.UTC()), Source: "temporal-intel",
	}, nil
}

// ParseTime accepts RFC 3339 or unix seconds.
func ParseTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, errors.New("empty time")
	}
	if allDigits(s) {
		var n int64
		for _, c := range s {
			n = n*10 + int64(c-'0')
			if n > 1<<40 {
				return time.Time{}, errors.New("unix seconds out of range")
			}
		}
		return time.Unix(n, 0).UTC(), nil
	}
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("time must be RFC 3339 or unix seconds: %w", err)
	}
	return v.UTC(), nil
}

func allDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
