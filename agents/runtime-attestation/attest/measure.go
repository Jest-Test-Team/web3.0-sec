package attest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Manifest lists what to measure, in order. Paths may be globs; matches are measured in
// lexical order so the PCR value is reproducible.
type Manifest struct {
	PCR   int      `json:"pcr,omitempty"`
	Files []string `json:"files"`
	// Optional: base directory for relative paths (defaults to the manifest's directory).
	Base string `json:"base,omitempty"`
	// Event names are paths relative to Base, so reference values do not depend on where the
	// verifier keeps its copy.
}

// MaxMeasuredFile bounds one measured file.
const MaxMeasuredFile = 2 << 30

// LoadManifest reads a manifest file.
func LoadManifest(path string) (*Manifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Manifest
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if m.Base == "" {
		m.Base = filepath.Dir(path)
	} else if !filepath.IsAbs(m.Base) {
		m.Base = filepath.Join(filepath.Dir(path), m.Base)
	}
	if m.PCR == 0 {
		m.PCR = DefaultPCR
	}
	if m.PCR < 0 || m.PCR > 23 {
		return nil, fmt.Errorf("pcr %d out of range", m.PCR)
	}
	return &m, nil
}

// Measure hashes every file the manifest names. A pattern matching nothing is an error: a
// missing binary must not silently drop out of the measurement.
func Measure(m *Manifest) ([]Event, error) {
	var events []Event
	for _, pat := range m.Files {
		full := pat
		if !filepath.IsAbs(pat) {
			full = filepath.Join(m.Base, pat)
		}
		matches, err := filepath.Glob(full)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", pat, err)
		}
		if len(matches) == 0 {
			return nil, fmt.Errorf("%s: nothing to measure", pat)
		}
		sort.Strings(matches)
		for _, p := range matches {
			d, err := hashFile(p)
			if err != nil {
				return nil, err
			}
			name := p
			if rel, err := filepath.Rel(m.Base, p); err == nil && !strings.HasPrefix(rel, "..") {
				name = filepath.ToSlash(rel)
			}
			events = append(events, Event{PCR: m.PCR, Name: name, Digest: d})
		}
	}
	return events, nil
}

func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s: not a regular file", p)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, MaxMeasuredFile+1))
	if err != nil {
		return "", err
	}
	if n > MaxMeasuredFile {
		return "", fmt.Errorf("%s: larger than 2 GiB", p)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
