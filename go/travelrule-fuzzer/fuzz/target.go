package fuzz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/travelrule"
	"github.com/Jest-Test-Team/web3.0-sec/go/wasmhost"
)

// Verdict is a target's normalized answer.
type Verdict struct {
	// Rejected: the target refused the input as malformed (HTTP 4xx or a structured engine error).
	Rejected bool `json:"rejected,omitempty"`
	// Crashed: an unexpected failure (HTTP 5xx, transport error, WASM trap).
	Crashed  bool     `json:"crashed,omitempty"`
	Error    string   `json:"error,omitempty"`
	Valid    *bool    `json:"valid,omitempty"`    // validate mode
	Decision string   `json:"decision,omitempty"` // decide mode
	Above    bool     `json:"above_threshold,omitempty"`
	IVMSOK   *bool    `json:"ivms101_valid,omitempty"`
	Codes    []string `json:"codes,omitempty"`
	Elapsed  string   `json:"elapsed"`
}

// Key is what equivalent inputs must agree on.
func (v Verdict) Key() string {
	b := func(p *bool) string {
		if p == nil {
			return "-"
		}
		return fmt.Sprint(*p)
	}
	return fmt.Sprintf("rej=%v crash=%v valid=%s decision=%s ivms=%s codes=%s", v.Rejected, v.Crashed, b(v.Valid), v.Decision, b(v.IVMSOK), strings.Join(v.Codes, ","))
}

// Target is a Travel Rule implementation under test.
type Target interface {
	Name() string
	Validate(ctx context.Context, payload []byte) Verdict
	Decide(ctx context.Context, transfer []byte) Verdict
	Close(ctx context.Context) error
}

func codesOf(issues []travelrule.Issue) []string {
	set := map[string]bool{}
	for _, i := range issues {
		if i.Severity == "error" {
			set[i.Code] = true
		}
	}
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// Embedded runs the H8 Rust core in-process (go/travelrule, through WASM).
type Embedded struct {
	mu     sync.Mutex
	e      *travelrule.Engine
	policy json.RawMessage
	opts   travelrule.ValidateOptions
}

// NewEmbedded loads the engine with policy (nil = the built-in baseline policy).
func NewEmbedded(ctx context.Context, policy json.RawMessage, opts travelrule.ValidateOptions) (*Embedded, error) {
	e, err := travelrule.New(ctx)
	if err != nil {
		return nil, err
	}
	if policy == nil {
		if policy, err = e.Baseline(ctx); err != nil {
			return nil, err
		}
	}
	return &Embedded{e: e, policy: policy, opts: opts}, nil
}

// Name implements Target.
func (t *Embedded) Name() string { return "embedded-h8" }

// Close implements Target.
func (t *Embedded) Close(ctx context.Context) error { return t.e.Close(ctx) }

// classify maps an engine error: structured ABI errors are clean rejections, anything else
// (traps, broken envelopes) is a crash, after which the instance is replaced.
func (t *Embedded) classify(ctx context.Context, err error, v *Verdict) {
	var we *wasmhost.Error
	if errors.As(err, &we) {
		v.Rejected, v.Error = true, we.Code
		return
	}
	v.Crashed, v.Error = true, err.Error()
	_ = t.e.Close(ctx)
	if e, nerr := travelrule.New(ctx); nerr == nil {
		t.e = e
	}
}

// Validate implements Target.
func (t *Embedded) Validate(ctx context.Context, payload []byte) Verdict {
	t.mu.Lock()
	defer t.mu.Unlock()
	start := time.Now()
	var v Verdict
	if !json.Valid(payload) { // not JSON at all: the request cannot even be encoded (HTTP: 400)
		v.Rejected, v.Error = true, "invalid JSON"
		v.Elapsed = time.Since(start).String()
		return v
	}
	rep, err := t.e.ValidateIVMS101(ctx, payload, t.opts)
	if err != nil {
		t.classify(ctx, err, &v)
	} else {
		ok := rep.Valid
		v.Valid, v.Codes = &ok, codesOf(rep.Issues)
	}
	v.Elapsed = time.Since(start).String()
	return v
}

// Decide implements Target.
func (t *Embedded) Decide(ctx context.Context, transfer []byte) Verdict {
	t.mu.Lock()
	defer t.mu.Unlock()
	start := time.Now()
	var v Verdict
	var tr travelrule.Transfer
	// Decode strictly, as the H8 service does: a silently dropped field (a typo such as
	// "walet") could change the decision.
	dec := json.NewDecoder(bytes.NewReader(transfer))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&tr); err != nil {
		// The Go binding cannot even represent the input: a clean rejection by the client.
		v.Rejected, v.Error = true, "decode: "+err.Error()
		v.Elapsed = time.Since(start).String()
		return v
	}
	d, err := t.e.Decide(ctx, t.policy, tr, nil)
	if err != nil {
		t.classify(ctx, err, &v)
	} else {
		decisionVerdict(d, &v)
	}
	v.Elapsed = time.Since(start).String()
	return v
}

func decisionVerdict(d *travelrule.Decision, v *Verdict) {
	v.Decision, v.Above = d.Decision, d.Applied.AboveThreshold
	if d.IVMS101 != nil {
		ok := d.IVMS101.Valid
		v.IVMSOK, v.Codes = &ok, codesOf(d.IVMS101.Issues)
	}
}

// HTTP targets an H8-compatible service (`travelrule serve` or a third-party gateway):
// POST {base}/v1/ivms101/validate {"payload":…, "options":…} → Report and
// POST {base}/v1/decide <transfer> → {"decision": Decision}.
type HTTP struct {
	Base   string
	Token  string
	Opts   travelrule.ValidateOptions
	Client *http.Client
}

// Name implements Target.
func (t *HTTP) Name() string { return t.Base }

// Close implements Target.
func (t *HTTP) Close(context.Context) error { return nil }

func (t *HTTP) post(ctx context.Context, path string, body []byte, out any) Verdict {
	start := time.Now()
	var v Verdict
	defer func() { v.Elapsed = time.Since(start).String() }()
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(t.Base, "/")+path, bytes.NewReader(body))
	if err != nil {
		v.Crashed, v.Error = true, err.Error()
		return v
	}
	req.Header.Set("Content-Type", "application/json")
	if t.Token != "" {
		req.Header.Set("Authorization", "Bearer "+t.Token)
	}
	c := t.Client
	if c == nil {
		c = &http.Client{Timeout: 15 * time.Second}
	}
	res, err := c.Do(req)
	if err != nil {
		v.Crashed, v.Error = true, err.Error()
		return v
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	switch {
	case res.StatusCode >= 500:
		v.Crashed, v.Error = true, fmt.Sprintf("HTTP %d: %.200s", res.StatusCode, b)
	case res.StatusCode == 401 || res.StatusCode == 403:
		v.Crashed, v.Error = true, fmt.Sprintf("HTTP %d: check -token", res.StatusCode)
	case res.StatusCode >= 400:
		v.Rejected, v.Error = true, fmt.Sprintf("HTTP %d", res.StatusCode)
	default:
		if err := json.Unmarshal(b, out); err != nil {
			v.Crashed, v.Error = true, "bad response JSON: "+err.Error()
		}
	}
	return v
}

// Validate implements Target.
func (t *HTTP) Validate(ctx context.Context, payload []byte) Verdict {
	opts, _ := json.Marshal(t.Opts)
	body := append(append(append([]byte(`{"payload":`), payload...), `,"options":`...), opts...)
	body = append(body, '}')
	var rep travelrule.Report
	v := t.post(ctx, "/v1/ivms101/validate", body, &rep)
	if !v.Rejected && !v.Crashed {
		ok := rep.Valid
		v.Valid, v.Codes = &ok, codesOf(rep.Issues)
	}
	return v
}

// Decide implements Target.
func (t *HTTP) Decide(ctx context.Context, transfer []byte) Verdict {
	var out struct {
		Decision travelrule.Decision `json:"decision"`
	}
	v := t.post(ctx, "/v1/decide", transfer, &out)
	if !v.Rejected && !v.Crashed {
		decisionVerdict(&out.Decision, &v)
	}
	return v
}
