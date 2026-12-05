package cloudflaredmanager

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"
)

// Credential is a detached in-memory named-tunnel credential. Native core must
// construct it only from its strictly admitted private snapshot, never a DTO.
// Formatting hides fields; Go strings cannot promise physical memory erasure.
type Credential struct{ AccountTag, TunnelSecret, TunnelID string }

func (Credential) Format(s fmt.State, _ rune)   { io.WriteString(s, "[private named-tunnel credential]") }
func (Credential) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

func prepareLaunch(d Definition, c Credential, edgeCA []byte) ([]*os.File, []string, error) {
	if validateEdgeCA(edgeCA) != nil {
		return nil, nil, ErrInvalid
	}
	raw, e := renderDefinition(d)
	if e != nil {
		return nil, nil, e
	}
	defer clear(raw)
	if c.TunnelID != d.TunnelID || len(c.AccountTag) != 32 {
		return nil, nil, ErrInvalid
	}
	for _, v := range c.AccountTag {
		if !(v >= 'a' && v <= 'f' || v >= '0' && v <= '9') {
			return nil, nil, ErrInvalid
		}
	}
	decoded, e := base64.StdEncoding.Strict().DecodeString(c.TunnelSecret)
	defer clear(decoded)
	if e != nil || len(decoded) != 32 || base64.StdEncoding.EncodeToString(decoded) != c.TunnelSecret {
		return nil, nil, ErrInvalid
	}
	// Marshal a private vendor-only anonymous value, not the redacted public view.
	credential, e := json.Marshal(struct{ AccountTag, TunnelSecret, TunnelID string }{c.AccountTag, c.TunnelSecret, c.TunnelID})
	if e != nil {
		return nil, nil, ErrInvalid
	}
	defer clear(credential)
	config, e := sealedConfig(raw)
	if e != nil {
		return nil, nil, ErrUnavailable
	}
	secret, e := sealedConfig(credential)
	if e != nil {
		config.Close()
		return nil, nil, ErrUnavailable
	}
	trust, e := sealedConfig(edgeCA)
	if e != nil {
		config.Close()
		secret.Close()
		return nil, nil, ErrUnavailable
	}
	return []*os.File{config, secret, trust}, []string{"tunnel", "--config", "/proc/self/fd/4", "--no-autoupdate", "--cacert", "/proc/self/fd/6", "run", "--protocol", "http2", "--credentials-file", "/proc/self/fd/5", d.TunnelID}, nil
}

// Process reports only child lifecycle, never provider health or tunnel readiness.
type Process struct {
	child  *managedProcess
	joined <-chan struct{}
}
type ProcessStatus struct {
	Exited bool
	Code   string
}

func (p *Process) Status() ProcessStatus {
	v := p.child.Status()
	return ProcessStatus{v.Exited, v.Code}
}
func (p *Process) Stop(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalid
	}
	p.child.cancel()
	select {
	case <-p.joined:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Start is the native-only primitive used AFTER separate durable live approval.
// It can contact Cloudflare and therefore must never be called for preparation,
// tests without separately authorized edge infrastructure, or startup recovery.
func (c *Component) Start(ctx context.Context, d Definition, credential Credential, edgeCA []byte) (*Process, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrInvalid
	}
	if !c.metadata.Modified || c.metadata.Version != "2026.11.0-happy-localonly.2" || c.metadata.SHA256 != "f010f0e7cb36798ba8d247dd7c24ccedbde8f80a20a3ee16e7264e89c99397ec" {
		return nil, ErrUnavailable
	}
	select {
	case c.budget <- struct{}{}:
	default:
		return nil, ErrUnavailable
	}
	files, args, e := prepareLaunch(d, credential, edgeCA)
	if e != nil {
		<-c.budget
		return nil, e
	}
	cleanup := func() {
		<-c.budget
		for _, f := range files {
			f.Close()
		}
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		cleanup()
		return nil, ErrClosed
	}
	binary, e := duplicateBinary(c.file)
	if e != nil {
		c.mu.Unlock()
		cleanup()
		return nil, ErrUnavailable
	}
	c.workers.Add(1)
	c.mu.Unlock()
	run, cancel := context.WithTimeout(ctx, 10*time.Minute)
	stopLife := context.AfterFunc(c.life, cancel)
	finish := func() { cancel(); stopLife(); binary.Close(); cleanup(); c.workers.Done() }
	if checkPinned(run, binary, c.metadata, c.custody) != nil {
		finish()
		return nil, ErrUnavailable
	}
	child, e := startManaged(run, func(bound context.Context) *exec.Cmd {
		cmd := exec.CommandContext(bound, "/proc/self/fd/3", args...)
		cmd.Args[0] = "happy-cloudflared-localonly"
		cmd.Dir = "/"
		cmd.Env = []string{"HOME=/nonexistent-happy-cloudflared", "XDG_CONFIG_HOME=/nonexistent-happy-cloudflared", "PATH=", "LANG=C", "LC_ALL=C"}
		cmd.ExtraFiles = append([]*os.File{binary}, files...)
		return cmd
	})
	if e != nil {
		finish()
		return nil, e
	}
	joined := make(chan struct{})
	go func() { <-child.done; finish(); close(joined) }()
	return &Process{child: child, joined: joined}, nil
}

// ValidateEdgeCA enforces an explicit bounded PEM certificate-authority set.
// The upstream --cacert branch uses this set exclusively for edge TLS; this is
// CA trust pinning, not a promise of leaf certificate or provider qualification.
func ValidateEdgeCA(raw []byte) error { return validateEdgeCA(raw) }
func validateEdgeCA(raw []byte) error {
	if len(raw) == 0 || len(raw) > 128<<10 {
		return ErrInvalid
	}
	rest := raw
	count := 0
	for len(bytes.TrimSpace(rest)) > 0 {
		rest = bytes.TrimSpace(rest)
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return ErrInvalid
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return ErrInvalid
		}
		cert, e := x509.ParseCertificate(block.Bytes)
		if e != nil || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 || time.Now().Before(cert.NotBefore) || !time.Now().Before(cert.NotAfter) {
			return ErrInvalid
		}
		count++
		if count > 32 {
			return ErrInvalid
		}
		rest = next
	}
	if count == 0 {
		return ErrInvalid
	}
	return nil
}
