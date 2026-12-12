//go:build integration

package store

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestPostgres(t *testing.T) {
	dsn := os.Getenv("PGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		dsn = "postgres://ceg:ceg-dev-only@127.0.0.1:5432/ceg?sslmode=disable&pool_max_conns=32"
	}
	ctx := context.Background()
	schema := fmt.Sprintf("pgw_test_%d", time.Now().UnixNano())
	s, err := OpenPostgres(ctx, dsn, schema)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer func() {
		s.pool.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
		s.Close()
	}()
	suite(t, s, "")
	// Re-opening migrates idempotently.
	s2, err := OpenPostgres(ctx, dsn, schema)
	if err != nil {
		t.Fatal(err)
	}
	s2.Close()
}
