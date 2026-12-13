package temporal

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Memory is an in-memory store, optionally backed by an append-only JSONL file.
type Memory struct {
	mu   sync.RWMutex
	by   map[string][]Record
	file *os.File
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory { return &Memory{by: map[string][]Record{}} }

// OpenFile loads (or creates) a JSONL log and appends new records to it.
func OpenFile(path string) (*Memory, error) {
	m := NewMemory()
	if f, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		line := 0
		for sc.Scan() {
			line++
			if len(sc.Bytes()) == 0 {
				continue
			}
			var r Record
			if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
				f.Close()
				return nil, fmt.Errorf("%s:%d: %w", path, line, err)
			}
			m.add(r)
		}
		f.Close()
		if err := sc.Err(); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return nil, err
	}
	m.file = f
	return m, nil
}

func (m *Memory) add(r Record) {
	k := r.Chain + "\x00" + r.Address
	m.by[k] = append(m.by[k], r)
}

// Append implements Store.
func (m *Memory) Append(_ context.Context, rs []Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.file != nil {
		var buf []byte
		for _, r := range rs {
			b, err := json.Marshal(r)
			if err != nil {
				return err
			}
			buf = append(append(buf, b...), '\n')
		}
		if _, err := m.file.Write(buf); err != nil {
			return err
		}
		if err := m.file.Sync(); err != nil {
			return err
		}
	}
	for _, r := range rs {
		m.add(r)
	}
	return nil
}

// History implements Store.
func (m *Memory) History(_ context.Context, chain, address string) ([]Record, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	h := append([]Record(nil), m.by[chain+"\x00"+address]...)
	sort.SliceStable(h, func(i, j int) bool { return h[i].RecordedAt.Before(h[j].RecordedAt) })
	return h, nil
}

// Close implements Store.
func (m *Memory) Close() error {
	if m.file != nil {
		return m.file.Close()
	}
	return nil
}

// Postgres stores records in a single append-only table.
type Postgres struct{ pool *pgxpool.Pool }

const pgSchema = `CREATE TABLE IF NOT EXISTS ceg_temporal_labels (
  id          BIGSERIAL PRIMARY KEY,
  chain       TEXT NOT NULL,
  address     TEXT NOT NULL,
  record      JSONB NOT NULL,
  recorded_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS ceg_temporal_labels_addr ON ceg_temporal_labels (chain, address, recorded_at);`

// OpenPostgres connects and creates the table if needed.
func OpenPostgres(ctx context.Context, dsn string) (*Postgres, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, err
	}
	if _, err := pool.Exec(ctx, pgSchema); err != nil {
		pool.Close()
		return nil, err
	}
	return &Postgres{pool: pool}, nil
}

// Append implements Store; all records commit in one transaction.
func (p *Postgres) Append(ctx context.Context, rs []Record) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		for _, r := range rs {
			b, err := json.Marshal(r)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO ceg_temporal_labels (chain, address, record, recorded_at) VALUES ($1,$2,$3,$4)`,
				r.Chain, r.Address, b, r.RecordedAt); err != nil {
				return err
			}
		}
		return nil
	})
}

// History implements Store.
func (p *Postgres) History(ctx context.Context, chain, address string) ([]Record, error) {
	rows, err := p.pool.Query(ctx, `SELECT record FROM ceg_temporal_labels WHERE chain=$1 AND address=$2 ORDER BY recorded_at, id`, chain, address)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Record
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		var r Record
		if err := json.Unmarshal(b, &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Close implements Store.
func (p *Postgres) Close() error { p.pool.Close(); return nil }
