package siem

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/collector"
)

// Output delivers alerts (and optionally the raw events) to one destination.
type Output interface {
	Name() string
	Send(ctx context.Context, alerts []Alert, events []collector.Event) error
	Close() error
}

// OutputConfig configures one output. Secrets are never put in the file: fields ending in _env
// name environment variables that hold them.
type OutputConfig struct {
	Type          string            `json:"type"`             // jsonl | syslog | webhook | otlp | opensearch
	Format        string            `json:"format,omitempty"` // jsonl: json | ocsf | cef; webhook: json | ocsf
	Path          string            `json:"path,omitempty"`   // jsonl: file, "-" for stdout
	IncludeEvents bool              `json:"include_events,omitempty"`
	Network       string            `json:"network,omitempty"` // syslog: udp | tcp | tls
	Address       string            `json:"address,omitempty"` // syslog: host:port
	CAFile        string            `json:"ca_file,omitempty"` // syslog tls
	Hostname      string            `json:"hostname,omitempty"`
	URL           string            `json:"url,omitempty"` // webhook, otlp (base, /v1/logs is added), opensearch
	SecretEnv     string            `json:"secret_env,omitempty"`
	HeadersEnv    map[string]string `json:"headers_env,omitempty"`  // header -> env var
	Index         string            `json:"index,omitempty"`        // opensearch alerts index (default ceg-alerts)
	EventsIndex   string            `json:"events_index,omitempty"` // opensearch events index (default ceg-events)
	UsernameEnv   string            `json:"username_env,omitempty"`
	PasswordEnv   string            `json:"password_env,omitempty"`
	ServiceName   string            `json:"service_name,omitempty"`
	MinSeverity   Severity          `json:"min_severity,omitempty"`
	Timeout       Duration          `json:"timeout,omitzero"`
	Retries       int               `json:"retries,omitempty"`
	// Template (opensearch) installs index templates on first use so that variable rule facts
	// and event payloads are stored as flat_object instead of causing mapping conflicts.
	Template bool `json:"template,omitempty"`
}

// NewOutput builds an output from its configuration. stdout is used for jsonl path "-".
func NewOutput(c OutputConfig, stdout io.Writer) (Output, error) {
	if c.MinSeverity != "" && c.MinSeverity.Rank() == 0 {
		return nil, fmt.Errorf("output %s: unknown min_severity %q", c.Type, c.MinSeverity)
	}
	var o Output
	var err error
	switch c.Type {
	case "jsonl":
		o, err = newJSONL(c, stdout)
	case "syslog":
		o, err = newSyslog(c)
	case "webhook":
		o, err = newWebhook(c)
	case "otlp":
		o, err = newOTLP(c)
	case "opensearch":
		o, err = newOpenSearch(c)
	default:
		return nil, fmt.Errorf("unknown output type %q (jsonl, syslog, webhook, otlp, opensearch)", c.Type)
	}
	if err != nil {
		return nil, err
	}
	if c.MinSeverity != "" {
		o = &filtered{Output: o, min: c.MinSeverity}
	}
	return o, nil
}

type filtered struct {
	Output
	min Severity
}

func (f *filtered) Send(ctx context.Context, alerts []Alert, events []collector.Event) error {
	var keep []Alert
	for _, a := range alerts {
		if a.Severity.Rank() >= f.min.Rank() {
			keep = append(keep, a)
		}
	}
	return f.Output.Send(ctx, keep, events)
}

func envOr(name string) string {
	if name == "" {
		return ""
	}
	return os.Getenv(name)
}

func (c OutputConfig) timeout() time.Duration {
	if c.Timeout.Duration > 0 {
		return c.Timeout.Duration
	}
	return 10 * time.Second
}

// --- jsonl -------------------------------------------------------------------------------------

type jsonlOut struct {
	mu     sync.Mutex
	w      io.Writer
	f      *os.File
	format string
	events bool
	name   string
}

func newJSONL(c OutputConfig, stdout io.Writer) (Output, error) {
	o := &jsonlOut{w: stdout, format: c.Format, events: c.IncludeEvents, name: "jsonl:" + c.Path}
	switch o.format {
	case "", "json":
		o.format = "json"
	case "ocsf", "cef":
	default:
		return nil, fmt.Errorf("jsonl output: unknown format %q (json, ocsf, cef)", c.Format)
	}
	if c.Path != "" && c.Path != "-" {
		f, err := os.OpenFile(c.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		o.f, o.w = f, f
	}
	return o, nil
}

func (o *jsonlOut) Name() string { return o.name }

func (o *jsonlOut) Send(_ context.Context, alerts []Alert, events []collector.Event) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	enc := json.NewEncoder(o.w)
	enc.SetEscapeHTML(false)
	if o.events {
		for i := range events {
			if err := enc.Encode(map[string]any{"type": "event", "event": events[i]}); err != nil {
				return err
			}
		}
	}
	for _, a := range alerts {
		var err error
		switch o.format {
		case "cef":
			_, err = fmt.Fprintln(o.w, CEF(a))
		case "ocsf":
			err = enc.Encode(OCSF(a))
		default:
			err = enc.Encode(a)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (o *jsonlOut) Close() error {
	if o.f != nil {
		return o.f.Close()
	}
	return nil
}

// --- syslog ------------------------------------------------------------------------------------

type syslogOut struct {
	mu   sync.Mutex
	c    OutputConfig
	tls  *tls.Config
	conn net.Conn
}

func newSyslog(c OutputConfig) (Output, error) {
	if c.Address == "" {
		return nil, errors.New("syslog output needs address")
	}
	switch c.Network {
	case "":
		c.Network = "udp"
	case "udp", "tcp", "tls":
	default:
		return nil, fmt.Errorf("syslog output: network %q (udp, tcp, tls)", c.Network)
	}
	o := &syslogOut{c: c}
	if c.Network == "tls" {
		host, _, _ := net.SplitHostPort(c.Address)
		o.tls = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
		if c.CAFile != "" {
			pem, err := os.ReadFile(c.CAFile)
			if err != nil {
				return nil, err
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("syslog output: no certificates in ca_file")
			}
			o.tls.RootCAs = pool
		}
	}
	return o, nil
}

func (o *syslogOut) Name() string { return "syslog:" + o.c.Network + "://" + o.c.Address }

func (o *syslogOut) dial(ctx context.Context) error {
	if o.conn != nil {
		return nil
	}
	d := &net.Dialer{Timeout: o.c.timeout()}
	var err error
	switch o.c.Network {
	case "tls":
		o.conn, err = (&tls.Dialer{NetDialer: d, Config: o.tls}).DialContext(ctx, "tcp", o.c.Address)
	default:
		o.conn, err = d.DialContext(ctx, o.c.Network, o.c.Address)
	}
	return err
}

func (o *syslogOut) Send(ctx context.Context, alerts []Alert, _ []collector.Event) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, a := range alerts {
		msg := Syslog(a, o.c.Hostname)
		var frame []byte
		if o.c.Network == "udp" {
			frame = []byte(msg)
		} else {
			frame = []byte(strconv.Itoa(len(msg)) + " " + msg) // RFC 6587 octet counting
		}
		var err error
		for attempt := 0; attempt < 2; attempt++ {
			if err = o.dial(ctx); err != nil {
				continue
			}
			_ = o.conn.SetWriteDeadline(time.Now().Add(o.c.timeout()))
			if _, err = o.conn.Write(frame); err == nil {
				break
			}
			o.conn.Close()
			o.conn = nil // reconnect once
		}
		if err != nil {
			return fmt.Errorf("syslog %s: %w", o.c.Address, err)
		}
	}
	return nil
}

func (o *syslogOut) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.conn != nil {
		return o.conn.Close()
	}
	return nil
}

// --- HTTP helpers ------------------------------------------------------------------------------

func postJSON(ctx context.Context, hc *http.Client, url string, body []byte, headers map[string]string, contentType string, retries int) error {
	var last error
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(1<<(attempt-1)) * 500 * time.Millisecond):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("User-Agent", Product.Name+"/"+Product.Version)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := hc.Do(req)
		if err != nil {
			last = err
			continue
		}
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode/100 == 2 {
			return nil
		}
		last = fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
		if resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
			return last // not retryable
		}
	}
	return last
}

func headersFromEnv(m map[string]string) map[string]string {
	out := map[string]string{}
	for h, env := range m {
		if v := os.Getenv(env); v != "" {
			out[h] = v
		}
	}
	return out
}

// --- webhook -----------------------------------------------------------------------------------

type webhookOut struct {
	c      OutputConfig
	hc     *http.Client
	secret []byte
}

func newWebhook(c OutputConfig) (Output, error) {
	if !strings.HasPrefix(c.URL, "https://") && !strings.HasPrefix(c.URL, "http://") {
		return nil, errors.New("webhook output needs an http(s) url")
	}
	if c.Format != "" && c.Format != "json" && c.Format != "ocsf" {
		return nil, fmt.Errorf("webhook output: format %q (json, ocsf)", c.Format)
	}
	if c.Retries == 0 {
		c.Retries = 3
	}
	o := &webhookOut{c: c, hc: &http.Client{Timeout: c.timeout()}}
	if c.SecretEnv != "" {
		s := os.Getenv(c.SecretEnv)
		if s == "" {
			return nil, fmt.Errorf("webhook output: %s is not set", c.SecretEnv)
		}
		o.secret = []byte(s)
	}
	return o, nil
}

func (o *webhookOut) Name() string { return "webhook:" + redactURL(o.c.URL) }

// SignWebhook returns the X-CEG-Signature header value for a body: t=<unix>,v1=<hex HMAC-SHA256
// of "<unix>.<body>">. Receivers recompute it and reject old timestamps to stop replays.
func SignWebhook(secret, body []byte, ts int64) string {
	m := hmac.New(sha256.New, secret)
	fmt.Fprintf(m, "%d.", ts)
	m.Write(body)
	return fmt.Sprintf("t=%d,v1=%s", ts, hex.EncodeToString(m.Sum(nil)))
}

// VerifyWebhook checks a signature header against a body, allowing tolerance of clock skew.
func VerifyWebhook(secret, body []byte, header string, now time.Time, tolerance time.Duration) error {
	var ts int64
	var sig string
	for _, part := range strings.Split(header, ",") {
		k, v, _ := strings.Cut(part, "=")
		switch k {
		case "t":
			ts, _ = strconv.ParseInt(v, 10, 64)
		case "v1":
			sig = v
		}
	}
	if ts == 0 || sig == "" {
		return errors.New("malformed signature header")
	}
	if d := now.Sub(time.Unix(ts, 0)); d > tolerance || d < -tolerance {
		return errors.New("signature timestamp outside tolerance")
	}
	want := SignWebhook(secret, body, ts)
	if !hmac.Equal([]byte(want), []byte(fmt.Sprintf("t=%d,v1=%s", ts, sig))) {
		return errors.New("signature mismatch")
	}
	return nil
}

func (o *webhookOut) Send(ctx context.Context, alerts []Alert, _ []collector.Event) error {
	if len(alerts) == 0 {
		return nil
	}
	items := make([]any, 0, len(alerts))
	for _, a := range alerts {
		if o.c.Format == "ocsf" {
			items = append(items, OCSF(a))
		} else {
			items = append(items, a)
		}
	}
	body, err := json.Marshal(map[string]any{"source": Product.Name, "version": Product.Version, "alerts": items})
	if err != nil {
		return err
	}
	h := headersFromEnv(o.c.HeadersEnv)
	h["X-CEG-Delivery"] = collector.EventID(string(body))
	if o.secret != nil {
		h["X-CEG-Signature"] = SignWebhook(o.secret, body, time.Now().Unix())
	}
	if err := postJSON(ctx, o.hc, o.c.URL, body, h, "application/json", o.c.Retries); err != nil {
		return fmt.Errorf("webhook %s: %w", redactURL(o.c.URL), err)
	}
	return nil
}

func (o *webhookOut) Close() error { return nil }

func redactURL(u string) string {
	if i := strings.Index(u, "?"); i >= 0 {
		u = u[:i] + "?…"
	}
	if i := strings.Index(u, "@"); i >= 0 {
		if j := strings.Index(u, "://"); j >= 0 && j < i {
			u = u[:j+3] + "…@" + u[i+1:]
		}
	}
	return u
}

// --- OTLP/HTTP logs ----------------------------------------------------------------------------

type otlpOut struct {
	c   OutputConfig
	hc  *http.Client
	url string
}

func newOTLP(c OutputConfig) (Output, error) {
	if c.URL == "" {
		c.URL = "http://127.0.0.1:4318"
	}
	u := strings.TrimRight(c.URL, "/")
	if !strings.HasSuffix(u, "/v1/logs") {
		u += "/v1/logs"
	}
	if c.Retries == 0 {
		c.Retries = 2
	}
	return &otlpOut{c: c, hc: &http.Client{Timeout: c.timeout()}, url: u}, nil
}

func (o *otlpOut) Name() string { return "otlp:" + redactURL(o.url) }

func (o *otlpOut) Send(ctx context.Context, alerts []Alert, _ []collector.Event) error {
	if len(alerts) == 0 {
		return nil
	}
	body, err := json.Marshal(OTLPLogs(alerts, o.c.ServiceName))
	if err != nil {
		return err
	}
	if err := postJSON(ctx, o.hc, o.url, body, headersFromEnv(o.c.HeadersEnv), "application/json", o.c.Retries); err != nil {
		return fmt.Errorf("otlp %s: %w", redactURL(o.url), err)
	}
	return nil
}

func (o *otlpOut) Close() error { return nil }

// --- OpenSearch / Elasticsearch bulk -----------------------------------------------------------

type openSearchOut struct {
	c         OutputConfig
	hc        *http.Client
	templated bool
}

func newOpenSearch(c OutputConfig) (Output, error) {
	if c.URL == "" {
		return nil, errors.New("opensearch output needs url")
	}
	if c.Index == "" {
		c.Index = "ceg-alerts"
	}
	if c.EventsIndex == "" {
		c.EventsIndex = "ceg-events"
	}
	if c.Retries == 0 {
		c.Retries = 2
	}
	return &openSearchOut{c: c, hc: &http.Client{Timeout: c.timeout()}}, nil
}

func (o *openSearchOut) Name() string { return "opensearch:" + redactURL(o.c.URL) }

// AlertDocument is the indexed form of an alert: the OCSF finding plus flat fields that
// dashboards group by.
func AlertDocument(a Alert) map[string]any {
	d := OCSF(a)
	d["@timestamp"] = a.TimeValue().UTC().Format(time.RFC3339)
	d["rule"], d["severity_name"], d["title"] = a.Rule, string(a.Severity), a.Title
	if a.Chain != "" {
		d["chain"] = string(a.Chain)
	}
	if a.Subject != nil {
		d["address"] = a.Subject.Address
	}
	return d
}

// IndexTemplates returns the OpenSearch index templates for the alert and event indexes.
func IndexTemplates(alertsIndex, eventsIndex string) map[string]any {
	flat := map[string]any{"type": "flat_object"}
	kw := map[string]any{"type": "keyword"}
	return map[string]any{
		"ceg-alerts": map[string]any{"index_patterns": []string{alertsIndex + "*"}, "priority": 100, "template": map[string]any{
			"mappings": map[string]any{"properties": map[string]any{
				"@timestamp": map[string]any{"type": "date"}, "rule": kw, "severity_name": kw, "chain": kw, "address": kw, "title": map[string]any{"type": "text"},
				"web3": map[string]any{"properties": map[string]any{"facts": flat, "provenance": flat, "rule": kw, "chain": kw, "address": kw, "tx_hash": kw}},
			}}}},
		"ceg-events": map[string]any{"index_patterns": []string{eventsIndex + "*"}, "priority": 100, "template": map[string]any{
			"mappings": map[string]any{"properties": map[string]any{
				"@timestamp": map[string]any{"type": "date"}, "kind": kw, "source": kw, "chain": kw, "tx_hash": kw, "data": flat,
			}}}},
	}
}

func (o *openSearchOut) ensureTemplates(ctx context.Context, h map[string]string) error {
	for name, body := range IndexTemplates(o.c.Index, o.c.EventsIndex) {
		b, _ := json.Marshal(body)
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, strings.TrimRight(o.c.URL, "/")+"/_index_template/"+name, bytes.NewReader(b))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		for k, v := range h {
			req.Header.Set(k, v)
		}
		resp, err := o.hc.Do(req)
		if err != nil {
			return err
		}
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			return fmt.Errorf("index template %s: HTTP %d: %s", name, resp.StatusCode, msg)
		}
	}
	o.templated = true
	return nil
}

func (o *openSearchOut) Send(ctx context.Context, alerts []Alert, events []collector.Event) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	n := 0
	for _, a := range alerts {
		_ = enc.Encode(map[string]any{"index": map[string]any{"_index": o.c.Index, "_id": a.ID}})
		_ = enc.Encode(AlertDocument(a))
		n++
	}
	if o.c.IncludeEvents {
		for _, e := range events {
			var data any
			_ = json.Unmarshal(e.Data, &data)
			_ = enc.Encode(map[string]any{"index": map[string]any{"_index": o.c.EventsIndex, "_id": e.ID}})
			_ = enc.Encode(map[string]any{"@timestamp": e.Time, "id": e.ID, "kind": e.Kind, "source": e.Source, "chain": e.Chain,
				"subject": e.Subject, "tags": e.Tags, "tx_hash": e.TxHash, "block": e.Block, "data": data})
			n++
		}
	}
	if n == 0 {
		return nil
	}
	h := headersFromEnv(o.c.HeadersEnv)
	url := strings.TrimRight(o.c.URL, "/") + "/_bulk"
	if user := envOr(o.c.UsernameEnv); user != "" {
		req, _ := http.NewRequest(http.MethodPost, url, nil)
		req.SetBasicAuth(user, envOr(o.c.PasswordEnv))
		h["Authorization"] = req.Header.Get("Authorization")
	}
	if o.c.Template && !o.templated {
		if err := o.ensureTemplates(ctx, h); err != nil {
			return fmt.Errorf("opensearch %s: %w", redactURL(o.c.URL), err)
		}
	}
	var lastErr error
	for attempt := 0; attempt <= o.c.Retries; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(buf.Bytes()))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-ndjson")
		for k, v := range h {
			req.Header.Set(k, v)
		}
		resp, err := o.hc.Do(req)
		if err != nil {
			lastErr = err
			time.Sleep(time.Duration(attempt+1) * 300 * time.Millisecond)
			continue
		}
		var r struct {
			Errors bool `json:"errors"`
			Items  []map[string]struct {
				Status int `json:"status"`
				Error  any `json:"error"`
			} `json:"items"`
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			lastErr = fmt.Errorf("HTTP %d: %.300s", resp.StatusCode, raw)
			if resp.StatusCode < 500 && resp.StatusCode != 429 {
				break
			}
			continue
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return fmt.Errorf("opensearch bulk: %w", err)
		}
		if r.Errors {
			for _, it := range r.Items {
				for _, v := range it {
					if v.Status >= 300 {
						return fmt.Errorf("opensearch bulk item failed (%d): %v", v.Status, v.Error)
					}
				}
			}
		}
		return nil
	}
	return fmt.Errorf("opensearch %s: %w", redactURL(o.c.URL), lastErr)
}

func (o *openSearchOut) Close() error { return nil }
