// Command intel-mock serves the Intelligence API over the synthetic mock dataset, so you can
// integrate without any vendor API key: `go run ./cmd/intel-mock -addr :8080`.
package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/mock"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/server"
)

func main() {
	addr := flag.String("addr", ":8080", "listen address")
	budget := flag.Uint64("budget", 0, "credit budget per window (0 = unlimited)")
	window := flag.Duration("window", time.Hour, "budget window")
	apiKey := flag.String("api-key", "", "require this API key (X-API-Key or Bearer)")
	flag.Parse()
	g := intel.NewGuard(intel.GuardConfig{Budget: *budget, Window: *window, DefaultCost: 5, CacheTTL: 30 * time.Second})
	cfg := server.Config{Client: intel.New([]intel.Provider{mock.New()}, intel.WithGuard(g))}
	if *apiKey != "" {
		cfg.APIKeys = []string{*apiKey}
	}
	srv := &http.Server{Addr: *addr, Handler: server.New(cfg), ReadHeaderTimeout: 5 * time.Second}
	log.Printf("intel-mock listening on %s (dataset %s)", *addr, mock.New().Dataset().Version)
	log.Fatal(srv.ListenAndServe())
}
