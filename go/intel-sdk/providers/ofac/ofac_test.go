package ofac

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
)

func load(tb testing.TB) *List {
	f, err := os.Open("testdata/sdn_sample.csv")
	if err != nil {
		tb.Fatal(err)
	}
	defer f.Close()
	l, err := Parse(f, "2026-01-01")
	if err != nil {
		tb.Fatal(err)
	}
	return l
}

func TestParseAndLookup(tb *testing.T) {
	l := load(tb)
	if len(l.Entries) != 4 {
		tb.Fatalf("entries %d", len(l.Entries))
	}
	cases := []struct {
		a    t.Address
		want int
	}{
		{t.Address{Chain: t.ChainEthereum, Address: "0x00000000000000000000000000000000000dead1"}, 1}, // case-insensitive EVM
		{t.Address{Chain: t.ChainBitcoin, Address: "bc1qexamplesyntheticaddress000000000000"}, 1},
		{t.Address{Chain: t.ChainTron, Address: "TExampleSyntheticTronAddress000001"}, 1},
		{t.Address{Chain: t.ChainEthereum, Address: "TExampleSyntheticTronAddress000001"}, 0},        // TRX code never matches Ethereum
		{t.Address{Chain: t.ChainPolygon, Address: "0x00000000000000000000000000000000000DEAD2"}, 1}, // USDT is chain-agnostic EVM
		{t.Address{Chain: t.ChainBitcoin, Address: "0x00000000000000000000000000000000000dead1"}, 0},
	}
	for _, c := range cases {
		if got := len(l.Lookup(c.a)); got != c.want {
			tb.Errorf("%+v: got %d want %d", c.a, got, c.want)
		}
	}
	s, _ := New(l).Sanctions(context.Background(), cases[0].a)
	if !s.Sanctioned || s.Hits[0].List != ListName || s.Hits[0].EntryID != "99901" || *s.Hits[0].ListVersion != "2026-01-01" {
		tb.Fatalf("%+v", s)
	}
}

func TestFetch(tb *testing.T) {
	body, _ := os.ReadFile("testdata/sdn_sample.csv")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Last-Modified", "Thu, 01 Jan 2026 10:00:00 GMT")
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	l, err := Fetch(context.Background(), nil, srv.URL)
	if err != nil || l.Version != "2026-01-01" || len(l.Entries) != 4 {
		tb.Fatalf("%v %+v", err, l)
	}
}
