// Package ofac screens addresses against the U.S. Treasury OFAC SDN list. It parses the
// "Digital Currency Address - <CODE> <address>" entries in the remarks column of SDN.CSV.
// The list is public; load it from a local file (air-gapped) or the official download URL.
package ofac

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
)

// DefaultURL is the official SDN CSV download.
const DefaultURL = "https://www.treasury.gov/ofac/downloads/sdn.csv"

// ListName identifies this list in SanctionsHit.List.
const ListName = "OFAC-SDN"

// Entry is one sanctioned digital-currency address.
type Entry struct {
	EntNum   string
	Name     string
	Program  string
	Currency string // OFAC currency code, e.g. XBT, ETH, TRX, USDT
	Address  string
}

// List is a parsed SDN digital-currency index.
type List struct {
	Version string // e.g. Last-Modified date or file label
	Entries []Entry
	index   map[string][]int // normalized address -> entry indexes
}

var dcaRe = regexp.MustCompile(`Digital Currency Address - ([A-Z0-9]+)\s+([A-Za-z0-9]+)`)

// Parse reads SDN.CSV (no header row; remarks are column 12).
func Parse(r io.Reader, version string) (*List, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	l := &List{Version: version, index: map[string][]int{}}
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("ofac: csv: %w", err)
		}
		if len(rec) < 12 {
			continue
		}
		for _, m := range dcaRe.FindAllStringSubmatch(rec[11], -1) {
			e := Entry{EntNum: strings.TrimSpace(rec[0]), Name: strings.TrimSpace(rec[1]), Program: strings.TrimSpace(rec[3]), Currency: m[1], Address: m[2]}
			l.index[norm(e.Address)] = append(l.index[norm(e.Address)], len(l.Entries))
			l.Entries = append(l.Entries, e)
		}
	}
	return l, nil
}

// Fetch downloads and parses the list; Version is set from Last-Modified.
func Fetch(ctx context.Context, hc *http.Client, url string) (*List, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 2 * time.Minute}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("ofac: download: HTTP %d", resp.StatusCode)
	}
	v := resp.Header.Get("Last-Modified")
	if tm, err := http.ParseTime(v); err == nil {
		v = tm.UTC().Format("2006-01-02")
	}
	return Parse(io.LimitReader(resp.Body, 64<<20), v)
}

func norm(a string) string {
	if strings.HasPrefix(a, "0x") || strings.HasPrefix(a, "0X") {
		return strings.ToLower(a)
	}
	return a // base58/bech32 are case-sensitive or canonical lower already
}

// chainsFor maps an OFAC currency code to the chains an address with that code can live on.
func chainsFor(code string) []t.Chain {
	switch code {
	case "XBT":
		return []t.Chain{t.ChainBitcoin}
	case "ETH", "ETC":
		return []t.Chain{t.ChainEthereum}
	case "TRX":
		return []t.Chain{t.ChainTron}
	case "USDT", "USDC":
		return []t.Chain{t.ChainEthereum, t.ChainTron, t.ChainPolygon, t.ChainArbitrum, t.ChainOptimism, t.ChainBase, t.ChainBSC}
	case "BSC":
		return []t.Chain{t.ChainBSC}
	case "ARB":
		return []t.Chain{t.ChainArbitrum}
	case "SOL":
		return []t.Chain{t.ChainSolana}
	}
	return nil
}

// Lookup returns entries for an address on a chain. EVM addresses also match across EVM chains
// when the currency code is chain-agnostic (USDT/USDC), but a TRX entry never matches Ethereum.
func (l *List) Lookup(a t.Address) []Entry {
	var out []Entry
	for _, i := range l.index[norm(a.Address)] {
		e := l.Entries[i]
		chains := chainsFor(e.Currency)
		if chains == nil { // unknown code: match on exact address only
			out = append(out, e)
			continue
		}
		for _, c := range chains {
			if c == a.Chain {
				out = append(out, e)
				break
			}
		}
	}
	return out
}

// Provider adapts a List to intel.Provider (sanctions only).
type Provider struct {
	intel.Unimplemented
	List *List
}

// New returns a provider over l.
func New(l *List) *Provider { return &Provider{List: l} }

func (p *Provider) Name() string { return "ofac" }

func (p *Provider) Supports(op intel.Op, _ t.Chain) bool { return op == intel.OpSanctions }

func (p *Provider) Sanctions(ctx context.Context, a t.Address) (*t.SanctionsScreening, error) {
	out := &t.SanctionsScreening{Subject: a, Hits: []t.SanctionsHit{}, Provenance: t.SourceProvenance{Provider: "ofac", Method: "sdn.csv lookup", RetrievedAt: intel.Timestamp()}}
	if rid := intel.RequestID(ctx); rid != "" {
		out.Provenance.RequestID = &rid
	}
	ver := p.List.Version
	for _, e := range p.List.Lookup(a) {
		out.Sanctioned = true
		out.Hits = append(out.Hits, t.SanctionsHit{List: ListName, EntryID: e.EntNum, Name: e.Name + " [" + e.Program + "]", ListVersion: &ver})
	}
	return out, nil
}
