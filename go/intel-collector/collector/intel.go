package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
)

// Watch is an address the collector follows, with free-form tags (treasury, hot-wallet,
// counterparty, agent:<id>) that detection rules can match on.
type Watch struct {
	Chain   t.Chain  `json:"chain"`
	Address string   `json:"address"`
	Tags    []string `json:"tags,omitempty"`
}

// Addr returns the chain-qualified address.
func (w Watch) Addr() t.Address { return t.Address{Chain: w.Chain, Address: w.Address} }

// IntelSource polls an intelligence client (crypto-intel-sdk) for each watched address and
// emits intel.risk, intel.labels and intel.sanctions events when the answer changes, plus
// transfer events for fund-flow edges it has not reported before. All calls go through the
// client's Credit Guard, so the collector cannot exceed the configured API budget.
type IntelSource struct {
	Client *intel.Client
	Watch  []Watch
	// Ops selects what to poll; default risk_score, labels, sanctions.
	Ops []intel.Op
	// EmitUnchanged emits a snapshot every cycle instead of only on change.
	EmitUnchanged bool
	// FlowLimit caps edges per fund-flow call (default 100).
	FlowLimit uint32
}

func (s *IntelSource) Name() string { return "intel" }

type intelCursor struct {
	Digest map[string]string `json:"digest"` // addr|op -> digest of last answer
	Last   map[string]string `json:"last"`   // addr|op -> last answer (compact JSON)
	FlowTS map[string]int64  `json:"flow_ts"`
}

func digest(v any) (string, []byte) {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8]), b
}

func (s *IntelSource) ops() []intel.Op {
	if len(s.Ops) > 0 {
		return s.Ops
	}
	return []intel.Op{intel.OpRiskScore, intel.OpLabels, intel.OpSanctions}
}

func sortedLabels(ls []t.Label) []t.Label {
	out := append([]t.Label{}, ls...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func labelKey(l t.Label) string { return l.Category + "\x1f" + l.Name }

func diffLabels(prev, cur []t.Label) (added, removed []t.Label) {
	p := map[string]bool{}
	for _, l := range prev {
		p[labelKey(l)] = true
	}
	c := map[string]bool{}
	for _, l := range cur {
		c[labelKey(l)] = true
		if !p[labelKey(l)] {
			added = append(added, l)
		}
	}
	for _, l := range prev {
		if !c[labelKey(l)] {
			removed = append(removed, l)
		}
	}
	return
}

func (s *IntelSource) Poll(ctx context.Context, st *State, emit func(Event)) error {
	if s.Client == nil {
		return errors.New("intel source has no client")
	}
	var cur intelCursor
	if _, err := st.Cursor(s.Name(), &cur); err != nil {
		return err
	}
	if cur.Digest == nil {
		cur.Digest, cur.Last, cur.FlowTS = map[string]string{}, map[string]string{}, map[string]int64{}
	}
	var errs []error
	for _, w := range s.Watch {
		a := intel.NormalizeAddress(w.Addr())
		for _, op := range s.ops() {
			if err := s.pollOne(ctx, &cur, w, a, op, emit); err != nil {
				if errors.Is(err, intel.ErrBudgetExceeded) {
					// Stop the cycle: further calls would also be refused.
					errs = append(errs, err)
					_ = st.SetCursor(s.Name(), cur)
					return errors.Join(errs...)
				}
				if !errors.Is(err, intel.ErrUnsupported) {
					errs = append(errs, fmt.Errorf("%s %s %s: %w", op, a.Chain, a.Address, err))
				}
			}
		}
	}
	if err := st.SetCursor(s.Name(), cur); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (s *IntelSource) emitSnap(w Watch, a t.Address, kind Kind, key string, prov *t.SourceProvenance, payload any, emit func(Event)) error {
	ev, err := NewEvent(kind, s.Name(), Now(), key, payload)
	if err != nil {
		return err
	}
	ev.Chain, ev.Subject, ev.Tags, ev.Provenance = a.Chain, &a, w.Tags, prov
	emit(ev)
	return nil
}

func (s *IntelSource) pollOne(ctx context.Context, cur *intelCursor, w Watch, a t.Address, op intel.Op, emit func(Event)) error {
	k := string(a.Chain) + "|" + a.Address + "|" + string(op)
	switch op {
	case intel.OpRiskScore:
		r, err := s.Client.RiskScore(ctx, a)
		if err != nil {
			return err
		}
		sum := RiskSummary{Score: r.Score, Level: r.Level}
		d, raw := digest(struct {
			RiskSummary
			S bool
			L []t.Label
		}{sum, r.Sanctioned, sortedLabels(r.Labels)})
		prevD, seen := cur.Digest[k]
		if seen && prevD == d && !s.EmitUnchanged {
			return nil
		}
		p := IntelRisk{Score: r.Score, Level: r.Level, Sanctioned: r.Sanctioned, Labels: sortedLabels(r.Labels), Initial: !seen}
		if seen {
			var prev struct{ RiskSummary }
			_ = json.Unmarshal([]byte(cur.Last[k]), &prev)
			if prev.Level != "" {
				ps := prev.RiskSummary
				p.Previous = &ps
			}
		}
		cur.Digest[k], cur.Last[k] = d, string(raw)
		return s.emitSnap(w, a, KindIntelRisk, k+"|"+d+"|"+prevD, &r.Provenance, p, emit)
	case intel.OpLabels:
		r, err := s.Client.Labels(ctx, a)
		if err != nil {
			return err
		}
		labels := sortedLabels(r.Labels)
		d, raw := digest(labels)
		prevD, seen := cur.Digest[k]
		if seen && prevD == d && !s.EmitUnchanged {
			return nil
		}
		p := IntelLabels{Labels: labels, Initial: !seen}
		if seen {
			var prev []t.Label
			_ = json.Unmarshal([]byte(cur.Last[k]), &prev)
			p.Added, p.Removed = diffLabels(prev, labels)
		}
		cur.Digest[k], cur.Last[k] = d, string(raw)
		return s.emitSnap(w, a, KindIntelLabels, k+"|"+d+"|"+prevD, &r.Provenance, p, emit)
	case intel.OpSanctions:
		r, err := s.Client.Sanctions(ctx, a)
		if err != nil {
			return err
		}
		hits := append([]t.SanctionsHit(nil), r.Hits...)
		sort.Slice(hits, func(i, j int) bool { return hits[i].List+hits[i].EntryID < hits[j].List+hits[j].EntryID })
		d, raw := digest(struct {
			S bool
			H []t.SanctionsHit
		}{r.Sanctioned, hits})
		prevD, seen := cur.Digest[k]
		if seen && prevD == d && !s.EmitUnchanged {
			return nil
		}
		p := IntelSanctions{Sanctioned: r.Sanctioned, Hits: hits, Initial: !seen}
		if seen {
			var prev struct{ S bool }
			_ = json.Unmarshal([]byte(cur.Last[k]), &prev)
			p.Previous = &prev.S
		}
		if p.Hits == nil {
			p.Hits = []t.SanctionsHit{}
		}
		cur.Digest[k], cur.Last[k] = d, string(raw)
		return s.emitSnap(w, a, KindIntelSanctions, k+"|"+d+"|"+prevD, &r.Provenance, p, emit)
	case intel.OpFundFlow:
		limit := s.FlowLimit
		if limit == 0 {
			limit = 100
		}
		depth := uint32(1)
		q := t.FlowQuery{Depth: &depth, Limit: &limit}
		if ts, ok := cur.FlowTS[k]; ok {
			q.FromTS = &ts
		}
		r, err := s.Client.FundFlow(ctx, a, q)
		if err != nil {
			return err
		}
		maxTS := cur.FlowTS[k]
		for _, e := range r.Edges {
			if e.Hop > 1 {
				continue
			}
			dir := "out"
			switch {
			case strings.EqualFold(e.From, a.Address) && strings.EqualFold(e.To, a.Address):
				dir = "self"
			case strings.EqualFold(e.To, a.Address):
				dir = "in"
			case !strings.EqualFold(e.From, a.Address):
				continue // not touching the subject
			}
			at := Now()
			if e.Timestamp != nil {
				at = time.Unix(*e.Timestamp, 0)
				if *e.Timestamp > maxTS {
					maxTS = *e.Timestamp
				}
			}
			tx := ""
			if e.TxHash != nil {
				tx = *e.TxHash
			}
			key := strings.Join([]string{string(a.Chain), tx, strings.ToLower(e.From), strings.ToLower(e.To), e.Asset, e.Amount}, "|")
			ev, err := NewEvent(KindTransfer, "intel", at, key, Transfer{From: e.From, To: e.To, Asset: e.Asset, Amount: e.Amount, Direction: dir})
			if err != nil {
				return err
			}
			prov := r.Provenance
			ev.Chain, ev.Subject, ev.Tags, ev.TxHash, ev.Provenance = a.Chain, &a, w.Tags, tx, &prov
			emit(ev)
		}
		if maxTS > 0 {
			// Re-query from the newest second seen: edges in the same second are de-duplicated by ID.
			cur.FlowTS[k] = maxTS
		}
		return nil
	case intel.OpBehavior:
		return intel.ErrUnsupported
	}
	return fmt.Errorf("unknown op %q", op)
}
