package firewall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/x402"
)

// FetchRequest is an HTTP request the gateway makes for an agent, paying x402 challenges.
type FetchRequest struct {
	Agent          string          `json:"agent"`
	Method         string          `json:"method,omitempty"`
	URL            string          `json:"url"`
	Header         http.Header     `json:"header,omitempty"`
	Body           []byte          `json:"body,omitempty"`
	Purpose        string          `json:"purpose,omitempty"`
	Intent         *DeclaredIntent `json:"intent,omitempty"`
	Mandate        string          `json:"mandate,omitempty"`
	StepUpID       string          `json:"step_up_id,omitempty"`
	IdempotencyKey string          `json:"idempotency_key,omitempty"`
}

// FetchResult is the final response and what the firewall decided.
type FetchResult struct {
	Status     int                      `json:"status"`
	Header     http.Header              `json:"header"`
	Body       []byte                   `json:"body"`
	Paid       bool                     `json:"paid"`
	Decision   *Decision                `json:"decision,omitempty"`
	Settlement *x402.SettlementResponse `json:"settlement,omitempty"`
}

const maxResponse = 16 << 20

// hop-by-hop and payment headers an agent may not set itself.
var dropHeaders = []string{"Connection", "Keep-Alive", "Proxy-Authorization", "Proxy-Connection", "Te", "Trailer",
	"Transfer-Encoding", "Upgrade", "Host", "Content-Length", x402.HeaderPaymentSignature, x402.HeaderXPayment}

func blockedIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.Equal(net.IPv4bcast) || (ip.To4() != nil && ip.To4()[0] == 100 && ip.To4()[1]&0xc0 == 64) // CGNAT
}

// HTTPClient is the outbound client: no redirects (a redirect could carry the payment elsewhere)
// and, unless private networks are allowed, no connections to internal addresses (checked on
// the resolved IP at dial time, so DNS rebinding does not help).
func (f *Firewall) HTTPClient() *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second}
	if !f.cfg.AllowPrivateNetworks {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if ip := net.ParseIP(host); ip == nil || blockedIP(ip) {
				return fmt.Errorf("refusing to connect to internal address %s", host)
			}
			return nil
		}
	}
	tr := &http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second,
		MaxIdleConns: 64, IdleConnTimeout: 60 * time.Second, Proxy: nil}
	return &http.Client{Transport: tr, Timeout: 60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (f *Firewall) do(ctx context.Context, c *http.Client, fr FetchRequest, extra http.Header) (*http.Response, []byte, error) {
	method := fr.Method
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, fr.URL, bytes.NewReader(fr.Body))
	if err != nil {
		return nil, nil, err
	}
	for k, vs := range fr.Header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	for _, h := range dropHeaders {
		req.Header.Del(h)
	}
	for k, vs := range extra {
		req.Header[k] = vs
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, nil, err
	}
	if len(body) > maxResponse {
		return nil, nil, errors.New("response too large")
	}
	return resp, body, nil
}

// Fetch performs the request; on HTTP 402 it asks the firewall, pays when approved, retries once
// and records the settlement.
func (f *Firewall) Fetch(ctx context.Context, fr FetchRequest) (*FetchResult, error) {
	a := f.agents[fr.Agent]
	if a == nil {
		return nil, fmt.Errorf("firewall: unknown agent %q", fr.Agent)
	}
	u, err := url.Parse(fr.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("firewall: bad URL %q", fr.URL)
	}
	if !hostAllowed(a.Hosts, u.Hostname()) {
		return nil, fmt.Errorf("firewall: host %s is not allowed for agent %s", u.Hostname(), a.ID)
	}
	c := f.HTTPClient()
	resp, body, err := f.do(ctx, c, fr, nil)
	if err != nil {
		return nil, err
	}
	res := &FetchResult{Status: resp.StatusCode, Header: resp.Header, Body: body}
	if resp.StatusCode != http.StatusPaymentRequired {
		return res, nil
	}
	ch, err := x402.ParseResponse(resp.Header, body)
	if err != nil {
		return res, nil // a 402 without x402 terms is returned as-is
	}
	d, err := f.Evaluate(ctx, Request{Agent: fr.Agent, IdempotencyKey: fr.IdempotencyKey, Challenge: ch, URL: fr.URL,
		Purpose: fr.Purpose, Intent: fr.Intent, Mandate: fr.Mandate, StepUpID: fr.StepUpID})
	if err != nil {
		return nil, err
	}
	res.Decision = d
	if d.Outcome != Approved {
		return res, nil
	}
	paid, pbody, err := f.do(ctx, c, fr, http.Header{http.CanonicalHeaderKey(d.Header): {d.Value}})
	if err != nil {
		// Unknown outcome: the server may have settled. Keep the reservation pending (the
		// authorization expires at validBefore) rather than refund money that may be spent.
		return nil, fmt.Errorf("firewall: paid request failed, payment %s left pending until it expires: %w", d.PaymentID, err)
	}
	s, serr := x402.ParseSettlement(paid.Header)
	if serr != nil {
		s = nil
	}
	ok := s != nil && s.Success || s == nil && paid.StatusCode < 300
	d.Value = "" // spent
	res.Status, res.Header, res.Body, res.Settlement = paid.StatusCode, paid.Header, pbody, s
	res.Paid = ok
	if !ok && d.Replayed {
		// This authorization may already have settled on an earlier attempt whose response was
		// lost (the merchant now refuses the used nonce). Refunding it could overspend: keep it
		// pending for reconciliation against the token contract.
		d.add("SETTLEMENT_UNKNOWN", "info", "settlement", "payment %s refused on retry; left pending for reconciliation", d.PaymentID)
		return res, nil
	}
	if err := f.Settle(ctx, fr.Agent, d.PaymentID, s, paid.StatusCode); err != nil {
		if !errors.Is(err, ErrUnrecorded) {
			return nil, err
		}
		d.add("SETTLEMENT_UNRECORDED", "info", "log", "%v; left pending for reconciliation", err)
	}
	return res, nil
}

// SanitizeHeader removes payment credentials from a header map before it is returned to callers.
func SanitizeHeader(h http.Header) http.Header {
	out := http.Header{}
	for k, v := range h {
		if strings.EqualFold(k, "Set-Cookie") {
			continue
		}
		out[k] = v
	}
	return out
}
