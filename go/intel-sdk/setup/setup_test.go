package setup

import (
	"context"
	"testing"
)

func TestBuild(tb *testing.T) {
	tb.Setenv("CEG_INTEL_PROVIDERS", "mock, ofac")
	tb.Setenv("OFAC_SDN_PATH", "../providers/ofac/testdata/sdn_sample.csv")
	tb.Setenv("CEG_INTEL_BUDGET", "50")
	c, err := Build(context.Background(), FromEnv())
	if err != nil || len(c.Providers()) != 2 || c.Guard().Usage().Budget != 50 {
		tb.Fatal(err)
	}
	if _, err := Build(context.Background(), Config{Providers: []string{"bcs"}}); err == nil {
		tb.Fatal("bcs without key must fail")
	}
	if _, err := Build(context.Background(), Config{Providers: []string{"nope"}}); err == nil {
		tb.Fatal("unknown provider must fail")
	}
}
