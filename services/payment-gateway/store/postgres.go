package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Postgres is a store shared by gateway replicas. Reservations serialize on transaction-scoped
// advisory locks per agent and per budget scope, so the check and the insert are atomic.
type Postgres struct{ pool *pgxpool.Pool }

var schemaName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// OpenPostgres connects, selects schema (created if missing; "" uses the DSN's search_path) and
// migrates.
func OpenPostgres(ctx context.Context, dsn, schema string) (*Postgres, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	if schema != "" {
		if !schemaName.MatchString(schema) {
			return nil, fmt.Errorf("store: bad schema name %q", schema)
		}
		cfg.ConnConfig.RuntimeParams["search_path"] = schema
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	p := &Postgres{pool: pool}
	if schema != "" {
		if _, err := pool.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS "+schema); err != nil {
			pool.Close()
			return nil, fmt.Errorf("store: create schema: %w", err)
		}
	}
	if err := p.migrate(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return p, nil
}

const ddl = `
CREATE TABLE IF NOT EXISTS pgw_payments (
  id           text PRIMARY KEY,
  agent        text NOT NULL,
  idem_key     text NOT NULL,
  request_hash text NOT NULL,
  amount       numeric(78,0) NOT NULL CHECK (amount >= 0),
  scopes       text[] NOT NULL,
  status       text NOT NULL CHECK (status IN ('pending','settled','released')),
  created_at   timestamptz NOT NULL,
  finished_at  timestamptz,
  result       jsonb,
  UNIQUE (agent, idem_key)
);
CREATE INDEX IF NOT EXISTS pgw_payments_agent_time ON pgw_payments (agent, created_at);
CREATE INDEX IF NOT EXISTS pgw_payments_scopes ON pgw_payments USING gin (scopes);
CREATE INDEX IF NOT EXISTS pgw_payments_pending ON pgw_payments (created_at) WHERE status = 'pending';
CREATE TABLE IF NOT EXISTS pgw_nonces (
  scope      text NOT NULL,
  nonce      text NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (scope, nonce)
);`

func (p *Postgres) migrate(ctx context.Context) error {
	// Serialize concurrent migrations from several replicas.
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('pgw_migrate', 0))"); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, ddl); err != nil {
		return fmt.Errorf("store: migrate: %w", err)
	}
	return tx.Commit(ctx)
}

func (p *Postgres) Close() { p.pool.Close() }

func num(s string) *big.Int {
	n, _ := new(big.Int).SetString(s, 10)
	if n == nil {
		n = new(big.Int)
	}
	return n
}

func usageTx(ctx context.Context, q pgx.Tx, scope string, since time.Time) (*big.Int, int64, error) {
	var s string
	var n int64
	err := q.QueryRow(ctx, `SELECT coalesce(sum(amount),0)::text, count(*) FROM pgw_payments
		WHERE $1 = ANY(scopes) AND status <> 'released' AND created_at >= $2`, scope, since).Scan(&s, &n)
	return num(s), n, err
}

func (p *Postgres) Reserve(ctx context.Context, r ReserveRequest) (*Record, error) {
	if err := validate(r); err != nil {
		return nil, err
	}
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	locks := append([]string{"agent:" + r.Agent}, scopes(r.Budgets)...)
	slices.Sort(locks) // fixed order: no deadlocks between overlapping reservations
	for _, l := range slices.Compact(locks) {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", "pgw:"+l); err != nil {
			return nil, err
		}
	}
	old, err := scanRecord(tx.QueryRow(ctx, selectCols+" WHERE agent=$1 AND idem_key=$2", r.Agent, r.Key))
	switch {
	case err == nil:
		if old.RequestHash != r.RequestHash {
			return nil, ErrConflict
		}
		if old.Status != Released {
			return nil, &DuplicateError{old}
		}
		if _, err := tx.Exec(ctx, "DELETE FROM pgw_payments WHERE id=$1", old.ID); err != nil {
			return nil, err
		}
	case !errors.Is(err, pgx.ErrNoRows):
		return nil, err
	}
	if r.RatePerMinute > 0 {
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM pgw_payments WHERE agent=$1 AND created_at > $2", r.Agent, r.Now.Add(-time.Minute)).Scan(&n); err != nil {
			return nil, err
		}
		if n >= r.RatePerMinute {
			return nil, ErrRate
		}
	}
	for _, b := range r.Budgets {
		used, n, err := usageTx(ctx, tx, b.Scope, b.Since)
		if err != nil {
			return nil, err
		}
		if err := check(b, used, n, r.Amount); err != nil {
			return nil, err
		}
	}
	rec := &Record{ID: newID(), Agent: r.Agent, Key: r.Key, RequestHash: r.RequestHash, Amount: new(big.Int).Set(r.Amount),
		Scopes: scopes(r.Budgets), Status: Pending, CreatedAt: r.Now.UTC().Truncate(time.Microsecond)}
	if _, err := tx.Exec(ctx, `INSERT INTO pgw_payments (id, agent, idem_key, request_hash, amount, scopes, status, created_at)
		VALUES ($1,$2,$3,$4,$5::numeric,$6,'pending',$7)`, rec.ID, rec.Agent, rec.Key, rec.RequestHash, rec.Amount.String(), rec.Scopes, rec.CreatedAt); err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23505" {
			return nil, ErrConflict
		}
		return nil, err
	}
	return rec, tx.Commit(ctx)
}

const selectCols = "SELECT id, agent, idem_key, request_hash, amount::text, scopes, status, created_at, result FROM pgw_payments"

func scanRecord(row pgx.Row) (*Record, error) {
	var r Record
	var amount, status string
	var result []byte
	if err := row.Scan(&r.ID, &r.Agent, &r.Key, &r.RequestHash, &amount, &r.Scopes, &status, &r.CreatedAt, &result); err != nil {
		return nil, err
	}
	r.Amount, r.Status, r.Result = num(amount), Status(status), result
	return &r, nil
}

func (p *Postgres) Attach(ctx context.Context, id string, result json.RawMessage) error {
	t, err := p.pool.Exec(ctx, "UPDATE pgw_payments SET result=$2 WHERE id=$1 AND status='pending'", id, []byte(result))
	if err != nil {
		return err
	}
	if t.RowsAffected() == 0 {
		return ErrState
	}
	return nil
}

func (p *Postgres) Finish(ctx context.Context, id string, st Status, result json.RawMessage) error {
	if st != Settled && st != Released {
		return ErrState
	}
	t, err := p.pool.Exec(ctx, `UPDATE pgw_payments SET status=$2, finished_at=now(), result=coalesce($3, result)
		WHERE id=$1 AND status='pending'`, id, string(st), nullJSON(result))
	if err != nil {
		return err
	}
	if t.RowsAffected() == 0 {
		return ErrState
	}
	return nil
}

func nullJSON(b json.RawMessage) any {
	if b == nil {
		return nil
	}
	return []byte(b)
}

func (p *Postgres) Get(ctx context.Context, agent, key, id string) (*Record, error) {
	var row pgx.Row
	if key != "" {
		row = p.pool.QueryRow(ctx, selectCols+" WHERE agent=$1 AND idem_key=$2", agent, key)
	} else {
		row = p.pool.QueryRow(ctx, selectCols+" WHERE id=$1 AND ($2 = '' OR agent=$2)", id, agent)
	}
	r, err := scanRecord(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, err
}

func (p *Postgres) Pending(ctx context.Context, before time.Time, limit int) ([]*Record, error) {
	if limit <= 0 {
		limit = 1000
	}
	rows, err := p.pool.Query(ctx, selectCols+" WHERE status='pending' AND created_at < $1 ORDER BY created_at LIMIT $2", before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Record
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *Postgres) Usage(ctx context.Context, scope string, since time.Time) (*big.Int, int64, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback(ctx)
	return usageTx(ctx, tx, scope, since)
}

func (p *Postgres) UseNonce(ctx context.Context, scope, nonce string, expires time.Time) error {
	if _, err := p.pool.Exec(ctx, "DELETE FROM pgw_nonces WHERE expires_at < now()"); err != nil {
		return err
	}
	t, err := p.pool.Exec(ctx, "INSERT INTO pgw_nonces (scope, nonce, expires_at) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING", scope, nonce, expires)
	if err != nil {
		return err
	}
	if t.RowsAffected() == 0 {
		return ErrReplay
	}
	return nil
}
