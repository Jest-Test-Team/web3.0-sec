package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/intent"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/ap2"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/declog"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/evm"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/inject"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/signer"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/stepup"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/store"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/x402"
)

// Outcomes.
const (
	Approved       = "approved"
	Denied         = "denied"
	StepUpRequired = "step_up_required"
	Duplicate      = "duplicate" // already settled under this idempotency key
)

// DeclaredIntent is what the agent (or its user) says the payment is for. The firewall verifies
// the exact typed data it is about to sign against it.
type DeclaredIntent struct {
	Recipient string `json:"recipient,omitempty"`
	Network   string `json:"network,omitempty"`
	Asset     string `json:"asset,omitempty"`
	MaxAmount string `json:"max_amount,omitempty"` // atomic units
}

// Request asks for a payment decision on an x402 challenge.
type Request struct {
	Agent          string                `json:"agent"`
	IdempotencyKey string                `json:"idempotency_key,omitempty"`
	Challenge      *x402.PaymentRequired `json:"challenge"`
	URL            string                `json:"url"` // the URL the agent requested
	Purpose        string                `json:"purpose,omitempty"`
	Intent         *DeclaredIntent       `json:"intent,omitempty"`
	Mandate        string                `json:"mandate,omitempty"` // AP2 payment mandate (chain)
	StepUpID       string                `json:"step_up_id,omitempty"`
	DryRun         bool                  `json:"dry_run,omitempty"`
}

// Reason explains part of a decision. Severity: reject, review or info.
type Reason struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Source   string `json:"source"`
	Message  string `json:"message"`
}

// StepUp tells the caller how the owner approves.
type StepUp struct {
	ID        string    `json:"id"`
	Owner     string    `json:"owner"`
	Summary   string    `json:"summary"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Decision is the firewall's answer.
type Decision struct {
	Outcome       string                    `json:"outcome"`
	Agent         string                    `json:"agent"`
	PaymentID     string                    `json:"payment_id,omitempty"`
	Binding       string                    `json:"binding,omitempty"`
	Requirement   *x402.PaymentRequirements `json:"requirement,omitempty"`
	Payer         string                    `json:"payer,omitempty"`
	Authorization *evm.Authorization        `json:"authorization,omitempty"`
	Header        string                    `json:"header,omitempty"`
	Value         string                    `json:"value,omitempty"` // the signed payment; a bearer credential until settled
	Summary       string                    `json:"summary,omitempty"`
	Reasons       []Reason                  `json:"reasons,omitempty"`
	Injection     *inject.Report            `json:"injection,omitempty"`
	KYT           *KYTResult                `json:"kyt,omitempty"`
	MandateScope  string                    `json:"mandate_scope,omitempty"`
	StepUp        *StepUp                   `json:"step_up,omitempty"`
	Settlement    json.RawMessage           `json:"settlement,omitempty"`
	LogSeq        *uint64                   `json:"log_seq,omitempty"`
	// Replayed: this is a stored payment returned for a repeated idempotency key; it may
	// already have been presented (and settled) before.
	Replayed bool `json:"replayed,omitempty"`
}

func (d *Decision) add(code, sev, src, f string, a ...any) {
	d.Reasons = append(d.Reasons, Reason{code, sev, src, fmt.Sprintf(f, a...)})
}

func (d *Decision) has(sev string) bool {
	for _, r := range d.Reasons {
		if r.Severity == sev {
			return true
		}
	}
	return false
}

// Firewall makes payment decisions.
type Firewall struct {
	cfg     *Config
	agents  map[string]*AgentPolicy
	signers map[string]signer.Signer
	store   store.Store
	intent  *intent.Verifier
	kyt     KYT
	stepup  *stepup.Manager
	log     DecisionLog
	Now     func() time.Time
}

// Deps are the firewall's collaborators; nil ones are disabled (Store defaults to memory).
type Deps struct {
	Signers map[string]signer.Signer
	Store   store.Store
	Intent  *intent.Verifier
	KYT     KYT
	StepUp  *stepup.Manager
	Log     DecisionLog
}

// DecisionLog records decisions; *declog.Log in production, a wrapper in fault-injection tests.
type DecisionLog interface {
	Append(ctx context.Context, entry any) (*declog.Record, error)
	Recent(n int) []declog.Record
	Head() (uint64, string)
}

// New builds a firewall. Intent and Signers are required.
func New(cfg *Config, d Deps) (*Firewall, error) {
	if d.Intent == nil {
		return nil, errors.New("firewall: intent verifier required")
	}
	if d.Store == nil {
		d.Store = store.NewMemory()
	}
	if l, ok := d.Log.(*declog.Log); ok && l == nil {
		d.Log = nil // a typed nil would look configured
	}
	f := &Firewall{cfg: cfg, agents: map[string]*AgentPolicy{}, signers: d.Signers, store: d.Store, intent: d.Intent,
		kyt: d.KYT, stepup: d.StepUp, log: d.Log, Now: time.Now}
	for i := range cfg.Agents {
		a := &cfg.Agents[i]
		if f.signers[a.Signer] == nil {
			return nil, fmt.Errorf("firewall: agent %s: signer %q not opened", a.ID, a.Signer)
		}
		f.agents[a.ID] = a
	}
	if !cfg.KYT.Disabled && d.KYT == nil {
		return nil, errors.New("firewall: KYT enabled but no screening client (set kyt.disabled to opt out)")
	}
	return f, nil
}

// Store exposes the state store.
func (f *Firewall) Store() store.Store { return f.store }

// StepUpManager exposes the passkey manager (nil when step-up is off).
func (f *Firewall) StepUpManager() *stepup.Manager { return f.stepup }

// Log exposes the decision log (may be nil).
func (f *Firewall) Log() DecisionLog { return f.log }

// Agent returns an agent's policy.
func (f *Firewall) Agent(id string) *AgentPolicy { return f.agents[id] }

func binding(agent, key string, r x402.PaymentRequirements, resource string) string {
	b, _ := json.Marshal([]string{"CEG-PAY-BINDING-v1", agent, key, r.Network, strings.ToLower(r.Asset), strings.ToLower(r.PayTo), r.Amount, resource})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func pow10(n int) *big.Int { return new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil) }

// minorUnits converts atomic token units to ISO 4217 minor units (2 decimals), rounding up.
func minorUnits(atomic *big.Int, decimals int) *big.Int {
	if decimals <= 2 {
		return new(big.Int).Mul(atomic, pow10(2-decimals))
	}
	d := pow10(decimals - 2)
	q, m := new(big.Int).QuoRem(atomic, d, new(big.Int))
	if m.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	return q
}

// pick selects the first requirement the agent's policy can pay.
func (f *Firewall) pick(a *AgentPolicy, ch *x402.PaymentRequired, d *Decision) (*x402.PaymentRequirements, *AssetPolicy) {
	var why []string
	for i := range ch.Accepts {
		r := ch.Accepts[i]
		as := a.asset(r.Network, r.Asset)
		amt, err := evm.Uint256(r.Amount)
		_, perr := evm.ParseAddress(strings.ToLower(r.PayTo))
		switch {
		case r.Scheme != x402.SchemeExact:
			why = append(why, fmt.Sprintf("%s: scheme %q unsupported", r.Network, r.Scheme))
		case r.TransferMethod() != x402.TransferMethodEIP3009:
			why = append(why, fmt.Sprintf("%s: transfer method %q unsupported", r.Network, r.TransferMethod()))
		case as == nil:
			why = append(why, fmt.Sprintf("%s %s: asset not allowed for this agent", r.Network, r.Asset))
		case err != nil || amt.Sign() <= 0:
			why = append(why, fmt.Sprintf("%s: bad amount %q", r.Network, r.Amount))
		case perr != nil:
			why = append(why, fmt.Sprintf("%s: bad payTo %q", r.Network, r.PayTo))
		case amt.Cmp(mustInt(as.PerPaymentMax)) > 0:
			why = append(why, fmt.Sprintf("%s: amount %s above per-payment max %s", r.Network, r.Amount, as.PerPaymentMax))
		default:
			if _, err := r.Domain(); err != nil {
				why = append(why, err.Error())
				continue
			}
			return &r, as
		}
	}
	d.add("NO_ACCEPTABLE_REQUIREMENT", "reject", "policy", "no payment option fits the policy: %s", strings.Join(why, "; "))
	return nil, nil
}

func (f *Firewall) record(ctx context.Context, d *Decision, req Request, extra map[string]any) error {
	if f.log == nil {
		return nil
	}
	e := map[string]any{"type": "payment.decision", "agent": d.Agent, "outcome": d.Outcome, "payment_id": d.PaymentID,
		"binding": d.Binding, "reasons": d.Reasons, "url": req.URL, "purpose": req.Purpose, "dry_run": req.DryRun,
		"idempotency_key": req.IdempotencyKey}
	if d.Requirement != nil {
		e["requirement"] = d.Requirement
	}
	if d.Authorization != nil {
		e["authorization"] = d.Authorization // never the signature: it is a bearer payment until settled
	}
	if d.KYT != nil {
		e["kyt"] = d.KYT
	}
	if d.Injection != nil && d.Injection.Score > 0 {
		e["injection"] = d.Injection
	}
	if d.MandateScope != "" {
		e["mandate_scope"] = d.MandateScope
	}
	if d.StepUp != nil {
		e["step_up"] = d.StepUp.ID
	}
	for k, v := range extra {
		e[k] = v
	}
	r, err := f.log.Append(ctx, e)
	if err != nil {
		d.add("LOG_FAILED", "info", "log", "%v", err)
		return err
	}
	d.LogSeq = &r.Seq
	return nil
}

// Evaluate decides on a payment and, when approved (and not a dry run), reserves budget and
// returns the signed payment header.
func (f *Firewall) Evaluate(ctx context.Context, req Request) (*Decision, error) {
	d := &Decision{Outcome: Denied, Agent: req.Agent}
	a := f.agents[req.Agent]
	if a == nil {
		return nil, fmt.Errorf("firewall: unknown agent %q", req.Agent)
	}
	if req.Challenge == nil || req.Challenge.Validate() != nil {
		return nil, errors.New("firewall: request has no valid x402 challenge")
	}
	now := f.Now()
	r, as := f.pick(a, req.Challenge, d)
	if r == nil {
		f.record(ctx, d, req, nil)
		return d, nil
	}
	d.Requirement = r
	sg := f.signers[a.Signer]
	d.Payer = sg.Address()
	amount := mustInt(r.Amount)
	chainID, _ := x402.ChainID(r.Network)
	resource := req.URL
	if req.Challenge.Resource != nil && req.Challenge.Resource.URL != "" {
		resource = req.Challenge.Resource.URL
	}
	key := req.IdempotencyKey
	if key == "" {
		key = "auto-" + x402.NewNonce()[2:34]
	}
	d.Binding = binding(a.ID, key, *r, resource)

	// Policy: hosts, payees.
	u, err := url.Parse(req.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		d.add("BAD_URL", "reject", "policy", "request URL %q is not http(s)", req.URL)
	} else {
		if !hostAllowed(a.Hosts, u.Hostname()) {
			d.add("HOST_NOT_ALLOWED", "reject", "policy", "host %s is not in the agent's allowlist", u.Hostname())
		}
		if ru, err := url.Parse(resource); err == nil && ru.Host != "" && !strings.EqualFold(ru.Hostname(), u.Hostname()) {
			d.add("RESOURCE_MISMATCH", "review", "policy", "challenge is for %s but the agent requested %s", ru.Hostname(), u.Hostname())
		}
	}
	payeeListed := false
	for _, p := range a.Payees {
		if evm.SameAddress(p, r.PayTo) {
			payeeListed = true
		}
	}
	if len(a.Payees) > 0 && !payeeListed {
		d.add("PAYEE_NOT_ALLOWED", "reject", "policy", "payee %s is not in the agent's allowlist", r.PayTo)
	}
	if v := r.MaxTimeoutSeconds; v <= 0 || v > 3600 {
		d.add("BAD_TIMEOUT", "reject", "policy", "maxTimeoutSeconds %d out of range", v)
	}

	// Prompt injection in what the server (and the agent) said.
	fields := map[string]string{"purpose": req.Purpose, "error": req.Challenge.Error}
	if res := req.Challenge.Resource; res != nil {
		fields["description"], fields["serviceName"] = res.Description, res.ServiceName
		fields["tags"] = strings.Join(res.Tags, " ")
	}
	if b, err := json.Marshal(req.Challenge.Extensions); err == nil && len(req.Challenge.Extensions) > 0 {
		fields["extensions"] = string(b)
	}
	if b, err := json.Marshal(r.Extra); err == nil {
		fields["extra"] = string(b)
	}
	host := ""
	if u != nil {
		host = u.Hostname()
	}
	rep := inject.Scan(inject.Input{Fields: fields, PayTo: r.PayTo, Amount: r.Amount, Decimals: as.Decimals, Host: host})
	d.Injection = &rep
	codes := make([]string, 0, len(rep.Findings))
	for _, fd := range rep.Findings {
		codes = append(codes, fd.Code+"@"+fd.Field)
	}
	switch {
	case rep.Score >= f.cfg.Injection.Block:
		d.add("PROMPT_INJECTION", "reject", "injection", "score %.2f: %s", rep.Score, strings.Join(codes, ", "))
	case rep.Score >= f.cfg.Injection.Review:
		d.add("PROMPT_INJECTION", "review", "injection", "score %.2f: %s", rep.Score, strings.Join(codes, ", "))
	}

	// KYT on the payee.
	if !f.cfg.KYT.Disabled {
		kctx, cancel := context.WithTimeout(ctx, time.Duration(f.cfg.KYT.TimeoutMS)*time.Millisecond)
		k, err := f.kyt.Screen(kctx, f.cfg.KYT.Chain, strings.ToLower(r.PayTo))
		cancel()
		switch {
		case err != nil && f.cfg.KYT.FailOpen:
			d.add("KYT_UNAVAILABLE", "review", "kyt", "%v", err)
		case err != nil:
			d.add("KYT_UNAVAILABLE", "reject", "kyt", "screening failed (fail closed): %v", err)
		default:
			d.KYT = k
			lv := levels[k.Level]
			switch {
			case k.Sanctioned:
				d.add("PAYEE_SANCTIONED", "reject", "kyt", "payee %s is sanctioned %v", r.PayTo, k.Labels)
			case lv >= levels[f.cfg.KYT.Block]:
				d.add("PAYEE_HIGH_RISK", "reject", "kyt", "payee risk %s (%.0f) %v", k.Level, k.Score, k.Labels)
			case lv >= levels[f.cfg.KYT.Review]:
				d.add("PAYEE_RISK", "review", "kyt", "payee risk %s (%.0f) %v", k.Level, k.Score, k.Labels)
			}
		}
	}

	// AP2 mandate.
	var mandateBudget *store.Budget
	var mandateNonce string
	if req.Mandate != "" || a.RequireMandate {
		mandateBudget, mandateNonce = f.checkMandate(ctx, d, req, a, *r, as, amount, resource, now)
	}

	// Build what will be signed and verify it against the declared intent.
	validity := time.Duration(min(r.MaxTimeoutSeconds, a.MaxValiditySeconds)) * time.Second
	if validity <= 0 {
		validity = time.Duration(a.MaxValiditySeconds) * time.Second
	}
	auth := x402.NewAuthorization(*r, sg.Address(), now, validity)
	dom, _ := r.Domain()
	digest, err := evm.AuthorizationDigest(dom, evm.TransferWithAuthorization, auth)
	if err != nil {
		d.add("BAD_REQUIREMENT", "reject", "x402", "%v", err)
	} else {
		f.checkIntent(ctx, d, req, a, *r, as, auth, dom, digest, chainID, now, payeeListed)
	}
	d.Summary = fmt.Sprintf("pay %s %s (%s atomic) on %s to %s for %s", decimal(amount, as.Decimals), as.Symbol, r.Amount, r.Network, r.PayTo, resource)

	// Step-up: required by amount or by review findings.
	needStepUp := d.has("review")
	if as.StepUpAbove != "" && amount.Cmp(mustInt(as.StepUpAbove)) > 0 {
		d.add("STEP_UP_AMOUNT", "info", "policy", "amount above %s needs the owner's approval", as.StepUpAbove)
		needStepUp = true
	}
	if needStepUp && !d.has("reject") {
		if req.StepUpID != "" && f.stepup != nil {
			bind, _ := hex.DecodeString(d.Binding)
			if req.DryRun {
				if c, err := f.stepup.Status(req.StepUpID); err != nil || !c.Approved {
					d.add("STEP_UP_INVALID", "reject", "step_up", "approval %s is not usable", req.StepUpID)
				}
			} else if err := f.stepup.Consume(req.StepUpID, bind); err != nil {
				d.add("STEP_UP_INVALID", "reject", "step_up", "%v", err)
			}
			needStepUp = d.has("reject")
		}
		if needStepUp && !d.has("reject") {
			if f.stepup == nil || a.Owner == "" || !f.stepup.HasPasskey(a.Owner) {
				d.add("STEP_UP_UNAVAILABLE", "reject", "step_up", "payment needs owner approval but no passkey step-up is configured")
			} else if req.DryRun {
				d.Outcome = StepUpRequired
				return d, nil
			} else {
				bind, _ := hex.DecodeString(d.Binding)
				c, err := f.stepup.Begin(a.Owner, bind, d.Summary)
				if err != nil {
					return nil, err
				}
				d.Outcome = StepUpRequired
				d.StepUp = &StepUp{ID: c.ID, Owner: c.Owner, Summary: c.Summary, ExpiresAt: c.ExpiresAt}
				f.record(ctx, d, req, nil)
				return d, nil
			}
		}
	}
	if d.has("reject") {
		if !req.DryRun {
			f.record(ctx, d, req, nil)
		}
		return d, nil
	}
	if req.DryRun {
		d.Outcome = Approved
		return d, nil
	}

	// Reserve atomically, then sign.
	win := a.WindowSeconds
	budgets := []store.Budget{{Scope: "asset:" + a.ID + ":" + r.Network + "/" + strings.ToLower(r.Asset), Limit: mustInt(as.WindowMax),
		Since: time.Unix(now.Unix()/win*win, 0)}}
	if mandateBudget != nil {
		budgets = append(budgets, *mandateBudget)
		if err := f.store.UseNonce(ctx, "ap2:"+mandateBudget.Scope, mandateNonce, now.Add(24*time.Hour)); err != nil {
			d.add("MANDATE_REPLAY", "reject", "ap2", "mandate nonce already used: %v", err)
			f.record(ctx, d, req, nil)
			return d, nil
		}
	}
	rec, err := f.store.Reserve(ctx, store.ReserveRequest{Agent: a.ID, Key: key, RequestHash: d.Binding, Amount: amount,
		Budgets: budgets, RatePerMinute: a.RatePerMinute, Now: now})
	var dup *store.DuplicateError
	switch {
	case errors.As(err, &dup):
		return f.replay(ctx, d, req, dup.Record)
	case errors.Is(err, store.ErrBudget):
		d.add("BUDGET_EXCEEDED", "reject", "budget", "%v", err)
	case errors.Is(err, store.ErrRate):
		d.add("RATE_LIMITED", "reject", "budget", "more than %d payments per minute", a.RatePerMinute)
	case errors.Is(err, store.ErrConflict):
		d.add("IDEMPOTENCY_CONFLICT", "reject", "budget", "idempotency key %q was used for a different payment", key)
	case err != nil:
		return nil, err
	}
	if d.has("reject") {
		f.record(ctx, d, req, nil)
		return d, nil
	}
	d.PaymentID = rec.ID
	sig, err := sg.SignDigest(ctx, digest)
	if err == nil {
		if got, rerr := evm.RecoverAddress(digest, sig); rerr != nil || got != sg.Address() {
			err = fmt.Errorf("signer returned a signature for %s", got)
		}
	}
	if err != nil {
		f.store.Finish(ctx, rec.ID, store.Released, nil)
		d.add("SIGNER_ERROR", "reject", "signer", "%v", err)
		f.record(ctx, d, req, nil)
		return d, nil
	}
	d.Header, d.Value, err = x402.BuildPayment(req.Challenge, *r, auth, sig)
	if err != nil {
		f.store.Finish(ctx, rec.ID, store.Released, nil)
		return nil, err
	}
	d.Authorization = &auth
	d.Outcome = Approved
	// The approval must be on the decision log before the signed payment leaves: no evidence,
	// no payment (fail closed).
	value := d.Value
	d.Value = ""
	if err := f.record(ctx, d, req, nil); err != nil {
		f.store.Finish(ctx, rec.ID, store.Released, nil)
		d.Outcome, d.Header, d.Authorization, d.LogSeq = Denied, "", nil, nil
		d.add("AUDIT_UNAVAILABLE", "reject", "log", "the decision log could not record this payment, so it was not released: %v", err)
		return d, nil
	}
	d.Value = value
	saved, _ := json.Marshal(d)
	if err := f.store.Attach(ctx, rec.ID, saved); err != nil {
		return nil, err
	}
	return d, nil
}

// replay answers a repeated idempotency key without signing again.
func (f *Firewall) replay(ctx context.Context, d *Decision, req Request, rec *store.Record) (*Decision, error) {
	var prev Decision
	if len(rec.Result) == 0 || json.Unmarshal(rec.Result, &prev) != nil {
		d.add("IN_PROGRESS", "reject", "budget", "payment %s under this key is still being decided", rec.ID)
		return d, nil
	}
	if rec.Status == store.Settled {
		prev.Outcome = Duplicate
		prev.Value, prev.Header = "", ""
	}
	prev.add("IDEMPOTENT_REPLAY", "info", "budget", "returned payment %s (%s) instead of paying again", rec.ID, rec.Status)
	prev.Replayed = true
	return &prev, nil
}

func (f *Firewall) checkMandate(ctx context.Context, d *Decision, req Request, a *AgentPolicy, r x402.PaymentRequirements,
	as *AssetPolicy, amount *big.Int, resource string, now time.Time) (*store.Budget, string) {
	switch {
	case req.Mandate == "":
		d.add("MANDATE_REQUIRED", "reject", "ap2", "this agent may only pay under an AP2 payment mandate")
		return nil, ""
	case f.cfg.AP2 == nil:
		d.add("MANDATE_UNSUPPORTED", "reject", "ap2", "AP2 mandates are not configured on this gateway")
		return nil, ""
	case as.Currency == "":
		d.add("MANDATE_UNSUPPORTED", "reject", "ap2", "asset %s has no currency for mandate amounts", r.Asset)
		return nil, ""
	}
	chain, err := ap2.VerifyChain(req.Mandate, ap2.VerifyOptions{Root: ap2.TrustedKeys(f.cfg.AP2.TrustedKeys), Audience: f.cfg.AP2.Audience, Now: now})
	if err != nil {
		d.add("MANDATE_INVALID", "reject", "ap2", "invalid_credential: %v", err)
		return nil, ""
	}
	scope, _ := ap2.HashB64(chain.Tokens[0].IssuerJWT, chain.Tokens[0].SDAlg())
	spentAtomic, uses, err := f.store.Usage(ctx, "ap2:"+scope, time.Time{})
	if err != nil {
		d.add("MANDATE_INVALID", "reject", "ap2", "usage lookup: %v", err)
		return nil, ""
	}
	pay := ap2.Payment{TransactionID: ap2.TransactionID(r.Network, r.Asset, r.PayTo, r.Amount, resource),
		Payee: ap2.Merchant{ID: strings.ToLower(r.PayTo)}, Amount: ap2.Amount{Amount: minorUnits(amount, as.Decimals).Int64(), Currency: as.Currency},
		Instrument: ap2.Instrument{ID: r.Network + "/" + strings.ToLower(r.Asset), Type: "x402"}, ExecutionDate: ap2.Today(now)}
	ev, err := ap2.Evaluate(chain, pay, ap2.Usage{Uses: uses, Spent: minorUnits(spentAtomic, as.Decimals).Int64()}, "")
	if err != nil {
		d.add("MANDATE_INVALID", "reject", "ap2", "invalid_credential: %v", err)
		return nil, ""
	}
	d.MandateScope = ev.Scope
	for _, v := range ev.Violations {
		d.add("MANDATE_"+strings.ToUpper(v.Code), "reject", "ap2", "%s", v.Message)
	}
	b := &store.Budget{Scope: "ap2:" + ev.Scope}
	if ev.BudgetMinor != nil {
		// minor units -> atomic (2-decimal currencies)
		b.Limit = new(big.Int).Mul(big.NewInt(*ev.BudgetMinor), pow10(max(as.Decimals-2, 0)))
	}
	if ev.MaxOccurrences != nil {
		b.MaxCount = *ev.MaxOccurrences
	}
	return b, chain.TerminalNonce
}

func (f *Firewall) checkIntent(ctx context.Context, d *Decision, req Request, a *AgentPolicy, r x402.PaymentRequirements, as *AssetPolicy,
	auth evm.Authorization, dom evm.Domain, digest []byte, chainID uint64, now time.Time, payeeListed bool) {
	td := x402.TypedData(dom, auth)
	// Defence in depth: the independent EIP-712 implementation must agree on the digest.
	h, err := f.intent.HashTypedData(ctx, td)
	if err != nil || strings.TrimPrefix(h.Digest, "0x") != hex.EncodeToString(digest) {
		d.add("DIGEST_MISMATCH", "reject", "intent", "typed-data digest cross-check failed")
		return
	}
	dec := uint32(as.Decimals)
	maxSpend := mustInt(as.PerPaymentMax)
	in := intent.Intent{Action: "transfer", ChainID: &chainID, From: auth.From, Token: r.Asset, Decimals: &dec}
	vs := uint64(a.MaxValiditySeconds)
	in.MaxValiditySecs = &vs
	if di := req.Intent; di != nil {
		if di.Network != "" && di.Network != r.Network {
			d.add("INTENT_NETWORK", "reject", "intent", "agent intended %s, payment is on %s", di.Network, r.Network)
		}
		if di.Asset != "" && !evm.SameAddress(di.Asset, r.Asset) {
			d.add("INTENT_ASSET", "reject", "intent", "agent intended asset %s, payment uses %s", di.Asset, r.Asset)
		}
		if di.Recipient != "" {
			in.Recipient = di.Recipient
		}
		if di.MaxAmount != "" {
			if m, err := evm.Uint256(di.MaxAmount); err == nil && m.Cmp(maxSpend) < 0 {
				maxSpend = m
			}
		}
	}
	if in.Recipient == "" && payeeListed {
		in.Recipient = r.PayTo
	}
	in.MaxSpend = &intent.AssetAmount{Token: r.Asset, Decimals: &dec, AmountRaw: maxSpend.String()}
	nowU := uint64(now.Unix())
	v, err := f.intent.Verify(ctx, intent.Request{Intent: in, Payload: mustJSON(map[string]any{"typed_data": td}), Now: &nowU})
	if err != nil {
		d.add("INTENT_ERROR", "reject", "intent", "%v", err)
		return
	}
	for _, rs := range v.Reasons {
		switch {
		case rs.Code == "RECIPIENT_UNSPECIFIED", strings.HasPrefix(rs.Code, "DOMAIN_NO_"), rs.Code == "NO_CLEAR_SIGNING":
			continue // payee policy and KYT govern the recipient; the domain is fixed by the requirement
		case rs.Severity == "reject":
			d.add("INTENT_"+rs.Code, "reject", "intent", "%s", rs.Message)
		default:
			d.add("INTENT_"+rs.Code, "review", "intent", "%s", rs.Message)
		}
	}
}

// Settle records the outcome of a payment the firewall approved: settled when the server
// confirmed it, otherwise released back to the budget.
func (f *Firewall) Settle(ctx context.Context, agent, paymentID string, s *x402.SettlementResponse, status int) error {
	paid := s != nil && s.Success || s == nil && status >= 200 && status < 300
	st := store.Released
	if paid {
		st = store.Settled
	}
	e := map[string]any{"http_status": status}
	if s != nil {
		e["settlement"] = s
	}
	return f.finish(ctx, agent, paymentID, st, s, e)
}

// finish records the outcome on the decision log, then in the store. If the log is unavailable
// the payment stays pending (and its budget reserved) until it can be recorded.
func (f *Firewall) finish(ctx context.Context, agent, paymentID string, st store.Status, s *x402.SettlementResponse, extra map[string]any) error {
	rec, err := f.store.Get(ctx, agent, "", paymentID)
	if err != nil {
		return err
	}
	if rec.Status != store.Pending {
		return store.ErrState
	}
	var prev Decision
	_ = json.Unmarshal(rec.Result, &prev)
	if s != nil {
		prev.Settlement = mustJSON(s)
	}
	prev.Value = "" // spent or void: never keep a usable payment around
	res, _ := json.Marshal(prev)
	if f.log != nil {
		e := map[string]any{"type": "payment.settlement", "agent": rec.Agent, "payment_id": paymentID, "status": string(st), "idempotency_key": rec.Key}
		for k, v := range extra {
			e[k] = v
		}
		if _, err := f.log.Append(ctx, e); err != nil {
			return fmt.Errorf("%w: %v", ErrUnrecorded, err)
		}
	}
	return f.store.Finish(ctx, paymentID, st, res)
}

// ErrUnrecorded: the outcome could not be written to the decision log; the payment stays pending.
var ErrUnrecorded = errors.New("payment outcome not recorded")

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func decimal(n *big.Int, dec int) string {
	r := new(big.Rat).SetFrac(n, pow10(dec))
	s := r.FloatString(dec)
	if strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	return s
}
