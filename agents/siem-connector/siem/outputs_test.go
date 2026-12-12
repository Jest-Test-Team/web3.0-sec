package siem

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/collector"
)

func sample() Alert {
	return Alert{ID: "0123456789abcdef0123456789abcdef", Rule: RuleContractUpgradeDetected, Title: "Proxy | upgraded", Description: "a=b\\c\nnext",
		Severity: SevCritical, Time: "2026-03-01T12:00:00Z", CreatedAt: "2026-03-01T12:00:05Z", Chain: t.ChainEthereum,
		Subject: &t.Address{Chain: t.ChainEthereum, Address: "0xproxy"}, TxHash: "0xtx", Block: &collector.BlockRef{Number: 7, Hash: "0xb"},
		Events: []string{"e1"}, Facts: map[string]any{"new": "0ximpl"}, Tags: []string{"proxy"}}
}

func TestCEFEscaping(tt *testing.T) {
	line := CEF(sample())
	if !strings.HasPrefix(line, `CEF:0|ChainEvidence Guard|siem-connector|0.1.0|ContractUpgradeDetected|Proxy \| upgraded|10|`) {
		tt.Fatal(line)
	}
	if !strings.Contains(line, `msg=a\=b\\c\nnext`) || strings.Contains(line, "\n") {
		tt.Fatal(line)
	}
	if !strings.Contains(line, "cn1=7") || !strings.Contains(line, "cs2=0xtx") {
		tt.Fatal(line)
	}
}

var rfc5424 = regexp.MustCompile(`^<(\d+)>1 (\S+) (\S+) (\S+) (\d+) (\S+) (\[ceg@\d+ (?:[^\]\\]|\\.)*\]) \x{feff}CEF:0\|`)

func TestSyslogFormat(tt *testing.T) {
	a := sample()
	a.Facts = nil
	a.Subject.Address = `0x"quoted]`
	m := rfc5424.FindStringSubmatch(Syslog(a, "host1"))
	if m == nil {
		tt.Fatal(Syslog(a, "host1"))
	}
	if m[1] != strconv.Itoa(10*8+2) || m[2] != "2026-03-01T12:00:00.000Z" || m[3] != "host1" || m[4] != "siem-connector" || m[6] != "ContractUpgradeDetected" {
		tt.Fatal(m)
	}
	if !strings.Contains(m[7], `address="0x\"quoted\]"`) {
		tt.Fatal(m[7])
	}
}

func TestOCSFAndOTLP(tt *testing.T) {
	f := OCSF(sample())
	if f["class_uid"] != 2004 || f["severity_id"] != 5 || f["type_uid"] != 200401 {
		tt.Fatal(f)
	}
	fi := f["finding_info"].(map[string]any)
	if fi["uid"] != sample().ID || fi["analytic"].(map[string]any)["name"] != RuleContractUpgradeDetected {
		tt.Fatal(fi)
	}
	if f["web3"].(map[string]any)["block_number"] != uint64(7) {
		tt.Fatal(f["web3"])
	}
	b, _ := json.Marshal(OTLPLogs([]Alert{sample()}, ""))
	var req struct {
		ResourceLogs []struct {
			ScopeLogs []struct {
				LogRecords []struct {
					TimeUnixNano   string `json:"timeUnixNano"`
					SeverityNumber int    `json:"severityNumber"`
					Attributes     []struct {
						Key string `json:"key"`
					} `json:"attributes"`
				} `json:"logRecords"`
			} `json:"scopeLogs"`
		} `json:"resourceLogs"`
	}
	if err := json.Unmarshal(b, &req); err != nil {
		tt.Fatal(err)
	}
	r := req.ResourceLogs[0].ScopeLogs[0].LogRecords[0]
	if r.SeverityNumber != 21 || r.TimeUnixNano != "1772366400000000000" || len(r.Attributes) < 6 {
		tt.Fatalf("%+v", r)
	}
}

func TestSyslogTransports(tt *testing.T) {
	// UDP
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		tt.Fatal(err)
	}
	defer pc.Close()
	o, err := NewOutput(OutputConfig{Type: "syslog", Network: "udp", Address: pc.LocalAddr().String(), Hostname: "h"}, nil)
	if err != nil {
		tt.Fatal(err)
	}
	if err := o.Send(context.Background(), []Alert{sample()}, nil); err != nil {
		tt.Fatal(err)
	}
	buf := make([]byte, 65536)
	pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil || !rfc5424.Match(buf[:n]) {
		tt.Fatalf("udp: %v %q", err, buf[:n])
	}
	o.Close()
	// TCP with octet counting
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tt.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 2)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		for range 2 {
			lenStr, err := r.ReadString(' ')
			if err != nil {
				return
			}
			n, _ := strconv.Atoi(strings.TrimSpace(lenStr))
			msg := make([]byte, n)
			io.ReadFull(r, msg)
			got <- string(msg)
		}
	}()
	o, err = NewOutput(OutputConfig{Type: "syslog", Network: "tcp", Address: ln.Addr().String()}, nil)
	if err != nil {
		tt.Fatal(err)
	}
	defer o.Close()
	if err := o.Send(context.Background(), []Alert{sample(), sample()}, nil); err != nil {
		tt.Fatal(err)
	}
	for range 2 {
		select {
		case m := <-got:
			if !rfc5424.MatchString(m) {
				tt.Fatal(m)
			}
		case <-time.After(2 * time.Second):
			tt.Fatal("tcp frame not received")
		}
	}
}

func TestWebhookSignedWithRetry(tt *testing.T) {
	tt.Setenv("HOOK_SECRET", "s3cret")
	var mu sync.Mutex
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n == 1 {
			w.WriteHeader(503)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if err := VerifyWebhook([]byte("s3cret"), body, r.Header.Get("X-CEG-Signature"), time.Now(), 5*time.Minute); err != nil {
			w.WriteHeader(401)
			return
		}
		if err := VerifyWebhook([]byte("wrong"), body, r.Header.Get("X-CEG-Signature"), time.Now(), 5*time.Minute); err == nil {
			w.WriteHeader(400)
			return
		}
		var p struct {
			Alerts []map[string]any `json:"alerts"`
		}
		json.Unmarshal(body, &p)
		if len(p.Alerts) != 1 || p.Alerts[0]["class_uid"] != 2004.0 || r.Header.Get("X-Tenant") != "acme" {
			w.WriteHeader(422)
			return
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()
	tt.Setenv("TENANT", "acme")
	o, err := NewOutput(OutputConfig{Type: "webhook", URL: srv.URL, Format: "ocsf", SecretEnv: "HOOK_SECRET", HeadersEnv: map[string]string{"X-Tenant": "TENANT"}}, nil)
	if err != nil {
		tt.Fatal(err)
	}
	if err := o.Send(context.Background(), []Alert{sample()}, nil); err != nil {
		tt.Fatal(err)
	}
	if calls != 2 {
		tt.Fatalf("calls %d", calls)
	}
	if _, err := NewOutput(OutputConfig{Type: "webhook", URL: srv.URL, SecretEnv: "UNSET_SECRET_ENV"}, nil); err == nil {
		tt.Fatal("missing secret accepted")
	}
	if err := VerifyWebhook([]byte("k"), []byte("b"), SignWebhook([]byte("k"), []byte("b"), time.Now().Add(-time.Hour).Unix()), time.Now(), time.Minute); err == nil {
		tt.Fatal("stale signature accepted")
	}
}

func TestOTLPAndOpenSearch(tt *testing.T) {
	var otlpBody map[string]any
	otlp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/logs" {
			w.WriteHeader(404)
			return
		}
		json.NewDecoder(r.Body).Decode(&otlpBody)
		w.Write([]byte(`{}`))
	}))
	defer otlp.Close()
	o, _ := NewOutput(OutputConfig{Type: "otlp", URL: otlp.URL}, nil)
	if err := o.Send(context.Background(), []Alert{sample()}, nil); err != nil || otlpBody["resourceLogs"] == nil {
		tt.Fatal(err, otlpBody)
	}
	var lines []string
	failItem := false
	templates := 0
	os := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, _ := r.BasicAuth()
		if r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/_index_template/") && u == "admin" {
			templates++
			w.Write([]byte(`{"acknowledged":true}`))
			return
		}
		if r.URL.Path != "/_bulk" || u != "admin" || p != "pw" || r.Header.Get("Content-Type") != "application/x-ndjson" {
			w.WriteHeader(400)
			return
		}
		b, _ := io.ReadAll(r.Body)
		lines = strings.Split(strings.TrimSpace(string(b)), "\n")
		if failItem {
			w.Write([]byte(`{"errors":true,"items":[{"index":{"status":400,"error":{"type":"mapper_parsing_exception"}}}]}`))
			return
		}
		w.Write([]byte(`{"errors":false,"items":[]}`))
	}))
	defer os.Close()
	tt.Setenv("OS_USER", "admin")
	tt.Setenv("OS_PASS", "pw")
	o, _ = NewOutput(OutputConfig{Type: "opensearch", URL: os.URL, UsernameEnv: "OS_USER", PasswordEnv: "OS_PASS", IncludeEvents: true, Template: true}, nil)
	e, _ := collector.NewEvent(collector.KindBlock, "s", time.Now(), "k", collector.Block{Hash: "0x1"})
	if err := o.Send(context.Background(), []Alert{sample()}, []collector.Event{e}); err != nil {
		tt.Fatal(err)
	}
	if len(lines) != 4 || !strings.Contains(lines[0], `"_id":"0123456789abcdef0123456789abcdef"`) || !strings.Contains(lines[1], `"@timestamp"`) || !strings.Contains(lines[2], "ceg-events") {
		tt.Fatal(lines)
	}
	if templates != 2 {
		tt.Fatalf("templates %d", templates)
	}
	failItem = true
	if err := o.Send(context.Background(), []Alert{sample()}, nil); err == nil {
		tt.Fatal("bulk item error ignored")
	}
}

type failingOutput struct{ fail bool }

func (f *failingOutput) Name() string { return "failing" }
func (f *failingOutput) Send(context.Context, []Alert, []collector.Event) error {
	if f.fail {
		return errors.New("down")
	}
	return nil
}
func (f *failingOutput) Close() error { return nil }

func TestPipelineRollsBackOnFailure(tt *testing.T) {
	var c Config
	c.Agent.MaxSpend = Amounts{"USDC": "10"}
	out := &failingOutput{fail: true}
	p := &Pipeline{Engine: NewEngine(c, nil), Outputs: []Output{out}, StatePath: tt.TempDir() + "/rules-state.json"}
	spend := func(key, amt string) collector.Event {
		return ev(tt, collector.KindAgentSpend, base, key, "", nil, collector.AgentSpend{AgentID: "a", Destination: "d", Asset: "USDC", Amount: amt})
	}
	batch := []collector.Event{spend("1", "6"), spend("2", "6")}
	if _, err := p.Process(context.Background(), batch); err == nil {
		tt.Fatal("want error")
	}
	out.fail = false
	alerts, err := p.Process(context.Background(), batch) // replay: windows were rolled back, so 12 > 10 fires once
	if err != nil || len(alerts) != 1 || alerts[0].Facts["window_total"] != "12" {
		tt.Fatalf("%v %v", alerts, err)
	}
	p2 := &Pipeline{Engine: NewEngine(c, nil), StatePath: p.StatePath}
	if err := p2.LoadStateFile(); err != nil {
		tt.Fatal(err)
	}
	if as, _ := p2.Process(context.Background(), []collector.Event{spend("3", "1")}); len(as) != 0 {
		tt.Fatal("state not restored: crossing should not fire twice")
	}
}
