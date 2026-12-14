// Package supplychain is the Go SDK for the ChainEvidence Guard smart contract supply chain
// scanner (H7). Go reads the project; the analysis is the Rust core (supplychain.wasm) shared
// with the native `ceg-supply-chain` binary, so both give identical results.
package supplychain

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/Jest-Test-Team/web3.0-sec/go/wasmhost"
)

//go:embed supplychain.wasm
var wasmBytes []byte

// Severities, least to most severe.
var Severities = []string{"info", "low", "medium", "high", "critical"}

// Rank returns 1..5 for a severity, 0 if unknown.
func Rank(s string) int { return slices.Index(Severities, s) + 1 }

// Finding is one problem.
type Finding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	File     string `json:"file"`
	Line     int    `json:"line,omitempty"`
	Package  string `json:"package,omitempty"`
	Message  string `json:"message"`
}

// Dependency is a discovered dependency.
type Dependency struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Spec      string `json:"spec"`
	Resolved  string `json:"resolved,omitempty"`
	File      string `json:"file"`
}

// Report is a scan result.
type Report struct {
	Spec         string         `json:"spec"`
	FilesScanned int            `json:"files_scanned"`
	Dependencies []Dependency   `json:"dependencies"`
	Findings     []Finding      `json:"findings"`
	Summary      map[string]int `json:"summary"`
}

// MaxSeverity returns the most severe finding's severity, or "".
func (r *Report) MaxSeverity() string {
	best := ""
	for _, f := range r.Findings {
		if Rank(f.Severity) > Rank(best) {
			best = f.Severity
		}
	}
	return best
}

// Scanner wraps the WASM module; safe for concurrent use.
type Scanner struct {
	mu sync.Mutex
	m  *wasmhost.Module
}

// New loads the embedded module.
func New(ctx context.Context) (*Scanner, error) {
	m, err := wasmhost.Load(ctx, wasmBytes)
	if err != nil {
		return nil, err
	}
	return &Scanner{m: m}, nil
}

// Close releases the runtime.
func (s *Scanner) Close(ctx context.Context) error { return s.m.Close(ctx) }

type input struct {
	Files      map[string]string `json:"files"`
	Advisories json.RawMessage   `json:"advisories,omitempty"`
}

// ScanFiles scans in-memory files (relative path → content). advisories is optional OSV JSON.
func (s *Scanner) ScanFiles(ctx context.Context, files map[string]string, advisories json.RawMessage) (*Report, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var r Report
	if err := s.m.Call(ctx, "supplychain.scan", input{files, advisories}, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// SARIF scans and returns a SARIF 2.1.0 log.
func (s *Scanner) SARIF(ctx context.Context, files map[string]string, advisories json.RawMessage) (json.RawMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out json.RawMessage
	err := s.m.Call(ctx, "supplychain.scan_sarif", input{files, advisories}, &out)
	return out, err
}

// Limits for reading a project.
const (
	MaxFileSize = 8 << 20
	MaxFiles    = 20000
)

var skipDirs = []string{".git", "node_modules", "lib", "out", "cache", "artifacts", "dependencies", "target", "broadcast", "typechain-types"}

var wantedNames = []string{".gitmodules", "foundry.toml", "remappings.txt", "soldeer.lock", "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}

// ReadProject collects the files the scanner looks at under root. Symlinks are not followed.
func ReadProject(root string) (map[string]string, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", root)
	}
	files := map[string]string{}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if p != root && slices.Contains(skipDirs, d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		if !slices.Contains(wantedNames, d.Name()) && !strings.HasSuffix(d.Name(), ".sol") {
			return nil
		}
		if len(files) >= MaxFiles {
			return errors.New("too many files")
		}
		fi, err := d.Info()
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > MaxFileSize {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		files[filepath.ToSlash(rel)] = string(b)
		return nil
	})
	return files, err
}
