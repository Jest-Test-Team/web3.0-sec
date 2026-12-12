// Package stepup is passkey (WebAuthn) step-up approval for high-risk payments. The gateway
// pauses a payment and creates a challenge whose bytes commit to that payment: SHA-256 over a
// domain tag, the payment binding and a random nonce. The owner approves on a passkey, and the
// approval can be used once, for that payment only, before it expires.
package stepup

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Config is the relying party.
type Config struct {
	RPID        string   `json:"rp_id"`
	RPName      string   `json:"rp_name,omitempty"`
	Origins     []string `json:"origins"`
	TTLSeconds  int      `json:"ttl_seconds,omitempty"`
	Credentials string   `json:"credentials_file,omitempty"` // registered passkeys (0600 JSON)
}

// Errors.
var (
	ErrUnknown     = errors.New("step-up challenge not found")
	ErrExpired     = errors.New("step-up challenge expired")
	ErrNotApproved = errors.New("step-up not approved yet")
	ErrUsed        = errors.New("step-up approval already used")
	ErrBinding     = errors.New("step-up approval was given for a different payment")
	ErrNoPasskey   = errors.New("owner has no registered passkey")
)

type user struct {
	id    string
	creds []webauthn.Credential
}

func (u *user) WebAuthnID() []byte                         { return []byte(u.id) }
func (u *user) WebAuthnName() string                       { return u.id }
func (u *user) WebAuthnDisplayName() string                { return u.id }
func (u *user) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// Challenge is a pending or approved step-up.
type Challenge struct {
	ID        string    `json:"id"`
	Owner     string    `json:"owner"`
	Summary   string    `json:"summary"`
	ExpiresAt time.Time `json:"expires_at"`
	Approved  bool      `json:"approved"`
	Used      bool      `json:"used"`
	binding   []byte
	session   webauthn.SessionData
	opts      *protocol.CredentialAssertion
}

// Manager keeps passkeys and challenges.
type Manager struct {
	mu    sync.Mutex
	wa    *webauthn.WebAuthn
	cfg   Config
	users map[string]*user
	regs  map[string]regSession
	chals map[string]*Challenge
	Now   func() time.Time
}

type regSession struct {
	owner   string
	session webauthn.SessionData
	expires time.Time
}

// New creates a manager and loads registered passkeys.
func New(cfg Config) (*Manager, error) {
	if cfg.RPName == "" {
		cfg.RPName = "ChainEvidence Guard payment approval"
	}
	if cfg.TTLSeconds == 0 {
		cfg.TTLSeconds = 300
	}
	wa, err := webauthn.New(&webauthn.Config{RPID: cfg.RPID, RPDisplayName: cfg.RPName, RPOrigins: cfg.Origins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired, ResidentKey: protocol.ResidentKeyRequirementPreferred}})
	if err != nil {
		return nil, fmt.Errorf("stepup: %w", err)
	}
	m := &Manager{wa: wa, cfg: cfg, users: map[string]*user{}, regs: map[string]regSession{}, chals: map[string]*Challenge{}, Now: time.Now}
	if cfg.Credentials != "" {
		b, err := os.ReadFile(cfg.Credentials)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if len(b) > 0 {
			var stored map[string][]webauthn.Credential
			if err := json.Unmarshal(b, &stored); err != nil {
				return nil, fmt.Errorf("stepup: %s: %w", cfg.Credentials, err)
			}
			for o, cs := range stored {
				m.users[o] = &user{id: o, creds: cs}
			}
		}
	}
	return m, nil
}

func randID(prefix string) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + hex.EncodeToString(b)
}

func (m *Manager) save() error {
	if m.cfg.Credentials == "" {
		return nil
	}
	stored := map[string][]webauthn.Credential{}
	for o, u := range m.users {
		stored[o] = u.creds
	}
	b, _ := json.MarshalIndent(stored, "", " ")
	tmp := m.cfg.Credentials + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.cfg.Credentials)
}

func (m *Manager) gc(now time.Time) {
	for id, c := range m.chals {
		if now.After(c.ExpiresAt.Add(time.Hour)) {
			delete(m.chals, id)
		}
	}
	for id, r := range m.regs {
		if now.After(r.expires) {
			delete(m.regs, id)
		}
	}
}

// HasPasskey reports whether owner can approve payments.
func (m *Manager) HasPasskey(owner string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.users[owner]
	return u != nil && len(u.creds) > 0
}

// BeginRegistration starts passkey registration for owner (an admin action).
func (m *Manager) BeginRegistration(owner string) (string, *protocol.CredentialCreation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.users[owner]
	if u == nil {
		u = &user{id: owner}
	}
	cc, sess, err := m.wa.BeginRegistration(u)
	if err != nil {
		return "", nil, err
	}
	id := randID("reg_")
	m.regs[id] = regSession{owner: owner, session: *sess, expires: m.Now().Add(time.Duration(m.cfg.TTLSeconds) * time.Second)}
	return id, cc, nil
}

// FinishRegistration completes registration with the browser's attestation response.
func (m *Manager) FinishRegistration(id string, r *http.Request) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	reg, ok := m.regs[id]
	if !ok || m.Now().After(reg.expires) {
		return ErrUnknown
	}
	delete(m.regs, id)
	u := m.users[reg.owner]
	if u == nil {
		u = &user{id: reg.owner}
	}
	cred, err := m.wa.FinishRegistration(u, reg.session, r)
	if err != nil {
		return fmt.Errorf("stepup: registration: %w", err)
	}
	u.creds = append(u.creds, *cred)
	m.users[reg.owner] = u
	return m.save()
}

func challengeBytes(binding, nonce []byte) []byte {
	h := sha256.New()
	h.Write([]byte("CEG-PAY-STEPUP-v1\x00"))
	h.Write(binding)
	h.Write(nonce)
	return h.Sum(nil)
}

// Begin creates a challenge for one payment (binding identifies it exactly).
func (m *Manager) Begin(owner string, binding []byte, summary string) (*Challenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.Now()
	m.gc(now)
	u := m.users[owner]
	if u == nil || len(u.creds) == 0 {
		return nil, ErrNoPasskey
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	opts, sess, err := m.wa.BeginLogin(u, webauthn.WithChallenge(challengeBytes(binding, nonce)), webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, err
	}
	c := &Challenge{ID: randID("stepup_"), Owner: owner, Summary: summary, ExpiresAt: now.Add(time.Duration(m.cfg.TTLSeconds) * time.Second),
		binding: bytes.Clone(binding), session: *sess, opts: opts}
	m.chals[c.ID] = c
	cp := *c
	return &cp, nil
}

// Options returns the WebAuthn assertion options for a pending challenge.
func (m *Manager) Options(id string) (*protocol.CredentialAssertion, *Challenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.chals[id]
	if !ok {
		return nil, nil, ErrUnknown
	}
	if m.Now().After(c.ExpiresAt) {
		return nil, nil, ErrExpired
	}
	cp := *c
	return c.opts, &cp, nil
}

// Finish verifies the passkey assertion and approves the challenge.
func (m *Manager) Finish(id string, r *http.Request) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.chals[id]
	if !ok {
		return ErrUnknown
	}
	if m.Now().After(c.ExpiresAt) {
		return ErrExpired
	}
	if c.Approved {
		return nil
	}
	u := m.users[c.Owner]
	cred, err := m.wa.FinishLogin(u, c.session, r)
	if err != nil {
		return fmt.Errorf("stepup: assertion: %w", err)
	}
	for i := range u.creds {
		if bytes.Equal(u.creds[i].ID, cred.ID) {
			u.creds[i].Authenticator.SignCount = cred.Authenticator.SignCount
		}
	}
	c.Approved = true
	return m.save()
}

// Consume spends an approval for exactly this payment.
func (m *Manager) Consume(id string, binding []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.chals[id]
	switch {
	case !ok:
		return ErrUnknown
	case !bytes.Equal(c.binding, binding):
		return ErrBinding
	case c.Used:
		return ErrUsed
	case m.Now().After(c.ExpiresAt):
		return ErrExpired
	case !c.Approved:
		return ErrNotApproved
	}
	c.Used = true
	return nil
}

// Status returns a copy of a challenge.
func (m *Manager) Status(id string) (*Challenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.chals[id]
	if !ok {
		return nil, ErrUnknown
	}
	cp := *c
	return &cp, nil
}
