package attest

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

// TPM quotes with a TPM 2.0: a device (/dev/tpmrm0) or an swtpm socket (tcp://host:2321).
// The attestation key is a restricted ECDSA P-256 primary key created from a fixed template
// in the owner hierarchy, so the same TPM always yields the same key and verifiers can pin it.
type TPM struct {
	tpm    transport.TPMCloser
	handle tpm2.TPMHandle
	name   tpm2.TPM2BName
	pub    []byte
}

// OpenTPM opens a TPM and loads the attestation key.
func OpenTPM(addr string) (*TPM, error) {
	var t transport.TPMCloser
	var err error
	switch {
	case strings.HasPrefix(addr, "tcp://"):
		t, err = dialSwtpm(strings.TrimPrefix(addr, "tcp://"))
	case addr == "":
		t, err = linuxtpm.Open("/dev/tpmrm0")
	default:
		t, err = linuxtpm.Open(addr)
	}
	if err != nil {
		return nil, fmt.Errorf("open TPM %q: %w", addr, err)
	}
	t = &retrying{TPMCloser: t}
	rsp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(akTemplate()),
	}.Execute(t)
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("create attestation key: %w", err)
	}
	pub, err := rsp.OutPublic.Contents()
	if err != nil {
		t.Close()
		return nil, err
	}
	pt, err := pub.Unique.ECC()
	if err != nil {
		t.Close()
		return nil, err
	}
	sec1 := append([]byte{4}, append(leftPad(pt.X.Buffer), leftPad(pt.Y.Buffer)...)...)
	return &TPM{tpm: t, handle: rsp.ObjectHandle, name: rsp.Name, pub: sec1}, nil
}

func akTemplate() tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true,
			UserWithAuth: true, Restricted: true, SignEncrypt: true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			Scheme: tpm2.TPMTECCScheme{
				Scheme:  tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
			},
			CurveID: tpm2.TPMECCNistP256,
		}),
	}
}

func leftPad(b []byte) []byte {
	if len(b) >= 32 {
		return b
	}
	return append(make([]byte, 32-len(b)), b...)
}

// PublicKey returns the attestation key, SEC1 uncompressed hex.
func (t *TPM) PublicKey() string { return hex.EncodeToString(t.pub) }

// Close flushes the key and closes the TPM.
func (t *TPM) Close() error {
	_, _ = tpm2.FlushContext{FlushHandle: t.handle}.Execute(t.tpm)
	return t.tpm.Close()
}

func pcrSelection(pcrs []int) tpm2.TPMLPCRSelection {
	sel := make([]byte, 3)
	for _, p := range pcrs {
		sel[p/8] |= 1 << (p % 8)
	}
	return tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{Hash: tpm2.TPMAlgSHA256, PCRSelect: sel}}}
}

// Quote resets the measurement PCRs, extends every event, and quotes them with the nonce.
// Only resettable PCRs (16, 23) can be used: the agent must be able to start from zero.
func (t *TPM) Quote(nonce []byte, events []Event) (*Evidence, error) {
	if len(nonce) == 0 || len(nonce) > 64 {
		return nil, errors.New("nonce must be 1..64 bytes")
	}
	used := map[int]bool{}
	for _, e := range events {
		if e.PCR != 16 && e.PCR != 23 {
			return nil, fmt.Errorf("%s: PCR %d is not resettable (use 16 or 23)", e.Name, e.PCR)
		}
		used[e.PCR] = true
	}
	if len(used) == 0 {
		used[DefaultPCR] = true
	}
	var list []int
	for p := range used {
		list = append(list, p)
		if _, err := (tpm2.PCRReset{PCRHandle: tpm2.AuthHandle{Handle: tpm2.TPMHandle(p), Auth: tpm2.PasswordAuth(nil)}}).Execute(t.tpm); err != nil {
			return nil, fmt.Errorf("reset PCR %d: %w", p, err)
		}
	}
	for _, e := range events {
		d, err := hex.DecodeString(e.Digest)
		if err != nil || len(d) != sha256.Size {
			return nil, fmt.Errorf("%s: bad digest", e.Name)
		}
		_, err = tpm2.PCRExtend{
			PCRHandle: tpm2.AuthHandle{Handle: tpm2.TPMHandle(e.PCR), Auth: tpm2.PasswordAuth(nil)},
			Digests:   tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{HashAlg: tpm2.TPMAlgSHA256, Digest: d}}},
		}.Execute(t.tpm)
		if err != nil {
			return nil, fmt.Errorf("extend PCR %d: %w", e.PCR, err)
		}
	}
	if len(list) == 2 && list[0] > list[1] {
		list[0], list[1] = list[1], list[0]
	}
	q, err := tpm2.Quote{
		SignHandle:     tpm2.AuthHandle{Handle: t.handle, Name: t.name, Auth: tpm2.PasswordAuth(nil)},
		QualifyingData: tpm2.TPM2BData{Buffer: nonce},
		InScheme: tpm2.TPMTSigScheme{
			Scheme:  tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSchemeHash{HashAlg: tpm2.TPMAlgSHA256}),
		},
		PCRSelect: pcrSelection(list),
	}.Execute(t.tpm)
	if err != nil {
		return nil, fmt.Errorf("quote: %w", err)
	}
	pcrs := map[string]string{}
	for _, p := range list {
		r, err := tpm2.PCRRead{PCRSelectionIn: pcrSelection([]int{p})}.Execute(t.tpm)
		if err != nil {
			return nil, fmt.Errorf("read PCR %d: %w", p, err)
		}
		if len(r.PCRValues.Digests) != 1 {
			return nil, fmt.Errorf("read PCR %d: no value", p)
		}
		pcrs[fmt.Sprint(p)] = hex.EncodeToString(r.PCRValues.Digests[0].Buffer)
	}
	host, _ := os.Hostname()
	return &Evidence{
		Spec:      "ceg-attest/1",
		Mode:      "tpm",
		Attest:    hex.EncodeToString(q.Quoted.Bytes()),
		Signature: hex.EncodeToString(tpm2.Marshal(q.Signature)),
		PublicKey: t.PublicKey(),
		PCRs:      pcrs,
		EventLog:  events,
		Host:      host,
	}, nil
}

// swtpm speaks raw TPM 2.0 commands on its server socket.
type swtpmConn struct {
	mu sync.Mutex
	c  net.Conn
}

func dialSwtpm(addr string) (transport.TPMCloser, error) {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	return &swtpmConn{c: c}, nil
}

func (s *swtpmConn) Send(cmd []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.c.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := s.c.Write(cmd); err != nil {
		return nil, err
	}
	hdr := make([]byte, 10)
	if _, err := io.ReadFull(s.c, hdr); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(hdr[2:6])
	if size < 10 || size > 1<<16 {
		return nil, fmt.Errorf("swtpm: bad response size %d", size)
	}
	rest := make([]byte, size-10)
	if _, err := io.ReadFull(s.c, rest); err != nil {
		return nil, err
	}
	return append(hdr, rest...), nil
}

func (s *swtpmConn) Close() error { return s.c.Close() }

// retrying resends commands the TPM answers with TPM_RC_RETRY, TPM_RC_YIELDED or
// TPM_RC_TESTING, as the TPM 2.0 spec expects callers to.
type retrying struct {
	transport.TPMCloser
}

func (r *retrying) Send(cmd []byte) ([]byte, error) {
	var rsp []byte
	var err error
	for attempt := 0; attempt < 20; attempt++ {
		rsp, err = r.TPMCloser.Send(cmd)
		if err != nil || len(rsp) < 10 {
			return rsp, err
		}
		switch binary.BigEndian.Uint32(rsp[6:10]) {
		case 0x922, 0x908, 0x90a: // RETRY, YIELDED, TESTING
			time.Sleep(time.Duration(attempt+1) * 20 * time.Millisecond)
			continue
		}
		return rsp, nil
	}
	return rsp, err
}
