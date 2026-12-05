// Package cloudflaredmanager admits the actual pinned official connector. Its
// offline component API cannot start a tunnel, log in, or accept arbitrary args.
package cloudflaredmanager

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

var ErrUnavailable = errors.New("cloudflared_component_unavailable")
var ErrInvalid = errors.New("cloudflared_invalid")
var ErrClosed = errors.New("cloudflared_closed")

const OfficialVersion = "2026.11.0"
const officialSource = "https://github.com/cloudflare/cloudflared/releases/tag/2026.11.0"
const officialLicense = "https://github.com/cloudflare/cloudflared/blob/2026.11.0/LICENSE"

// DescriptorCustody is a trusted native installation bridge, never config/HTTP.
// Production must use the existing reviewed ancestry/ACL admission primitives.
type DescriptorCustody func(*os.File) bool
type Installation struct {
	BinaryPath string
	Custody    DescriptorCustody
}
type Metadata struct {
	Modified              bool   `json:"modified"`
	CandidateSourceCommit string `json:"candidateSourceCommit,omitempty"`
	Version               string `json:"version"`
	SHA256                string `json:"sha256"`
	Platform              string `json:"platform"`
	SourceURL             string `json:"sourceURL"`
	LicenseURL            string `json:"licenseURL"`
	LiveQualified         bool   `json:"liveQualified"`
}
type Component struct {
	mu       sync.Mutex
	file     *os.File
	custody  DescriptorCustody
	metadata Metadata
	closed   bool
	life     context.Context
	cancel   context.CancelFunc
	workers  sync.WaitGroup
	done     chan struct{}
	budget   chan struct{}
}

func (*Component) Format(s fmt.State, _ rune)     { io.WriteString(s, "[verified cloudflared component]") }
func (c *Component) MarshalJSON() ([]byte, error) { return []byte(`{"component":"cloudflared"}`), nil }
func officialMetadata() (Metadata, error) {
	if runtime.GOOS != "linux" {
		return Metadata{}, ErrUnavailable
	}
	var sha string
	switch runtime.GOARCH {
	case "amd64":
		sha = "51f7c68b57ed7269164075d7e789efce5b59355982f06392deeb037d982a51fd"
	case "arm64":
		sha = "abe54a006acf9faf2d19ee9d953cb0d0804e92f59c5382a162e57b84d086f56f"
	default:
		return Metadata{}, ErrUnavailable
	}
	return Metadata{Version: OfficialVersion, SHA256: sha, Platform: runtime.GOOS + "/" + runtime.GOARCH, SourceURL: officialSource, LicenseURL: officialLicense}, nil
}

// Open retains the original official-release offline-only allowlist.
func Open(ctx context.Context, in Installation) (*Component, error) {
	metadata, e := officialMetadata()
	if e != nil {
		return nil, e
	}
	return openPinned(ctx, in, metadata)
}

// OpenRestricted admits only the separately reviewed modified candidate. It is
// not an official release/signature, live grant, or generic configurable hash.
func OpenRestricted(ctx context.Context, in Installation) (*Component, error) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return nil, ErrUnavailable
	}
	return openPinned(ctx, in, Metadata{Modified: true, CandidateSourceCommit: "9c29d765a3b39d86e0f41da77f1a95aedb0f0bc9", Version: "2026.11.0-happy-localonly.2", SHA256: "f010f0e7cb36798ba8d247dd7c24ccedbde8f80a20a3ee16e7264e89c99397ec", Platform: "linux/amd64", SourceURL: officialSource, LicenseURL: officialLicense})
}
func openPinned(ctx context.Context, in Installation, metadata Metadata) (*Component, error) {
	if ctx == nil || ctx.Err() != nil || in.Custody == nil || !filepath.IsAbs(in.BinaryPath) || filepath.Clean(in.BinaryPath) != in.BinaryPath || strings.ContainsAny(in.BinaryPath, "\r\n\x00") || len(in.BinaryPath) > 4096 {
		return nil, ErrInvalid
	}

	st, e := os.Lstat(in.BinaryPath)
	if e != nil || !st.Mode().IsRegular() {
		return nil, ErrUnavailable
	}
	f, e := openBinaryDescriptor(in.BinaryPath)
	if e != nil {
		return nil, ErrUnavailable
	}
	good := false
	defer func() {
		if !good {
			f.Close()
		}
	}()
	actual, e := f.Stat()
	if e != nil || !os.SameFile(st, actual) || checkPinned(ctx, f, metadata, in.Custody) != nil {
		return nil, ErrUnavailable
	}
	life, cancel := context.WithCancel(context.Background())
	c := &Component{file: f, custody: in.Custody, metadata: metadata, life: life, cancel: cancel, done: make(chan struct{}), budget: make(chan struct{}, 2)}
	out, e := c.runOffline(ctx, []string{"--version"}, nil, nil)
	defer clear(out)
	if e != nil || !strings.HasPrefix(string(out), "cloudflared version "+metadata.Version+" (built ") {
		c.Close(context.Background())
		return nil, ErrUnavailable
	}
	good = true
	return c, nil
}
func checkPinned(ctx context.Context, f *os.File, m Metadata, custody DescriptorCustody) error {
	before, e := f.Stat()
	if e != nil || !before.Mode().IsRegular() || before.Size() < 20 || before.Size() > 100<<20 || !custody(f) || nativeBinary(f) != nil {
		return ErrUnavailable
	}
	var header [20]byte
	if _, e = f.ReadAt(header[:], 0); e != nil || !nativeELF(header) {
		return ErrUnavailable
	}
	h := sha256.New()
	if n, e := io.Copy(h, contextReader{ctx, io.NewSectionReader(f, 0, before.Size())}); e != nil || n != before.Size() || hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		return ErrUnavailable
	}
	after, e := f.Stat()
	if e != nil || !os.SameFile(before, after) || before.Size() != after.Size() || before.Mode() != after.Mode() || !before.ModTime().Equal(after.ModTime()) || nativeBinary(f) != nil || !custody(f) {
		return ErrUnavailable
	}
	return nil
}
func (c *Component) Metadata() Metadata { return c.metadata }
func (c *Component) Close(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalid
	}
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		c.cancel()
		go func() { c.workers.Wait(); c.file.Close(); close(c.done) }()
	}
	done := c.done
	c.mu.Unlock()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type boundedOutput struct {
	bytes.Buffer
	limit int
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.limit {
		return 0, ErrUnavailable
	}
	return b.Buffer.Write(p)
}
func (c *Component) runOffline(ctx context.Context, args []string, stdin io.Reader, files []*os.File) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrInvalid
	}
	select {
	case c.budget <- struct{}{}:
		defer func() { <-c.budget }()
	case <-ctx.Done():
		return nil, ErrUnavailable
	case <-c.life.Done():
		return nil, ErrClosed
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	f, e := duplicateBinary(c.file)
	if e != nil {
		c.mu.Unlock()
		return nil, ErrUnavailable
	}
	c.workers.Add(1)
	c.mu.Unlock()
	defer c.workers.Done()
	defer f.Close()
	run, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stop := context.AfterFunc(c.life, cancel)
	defer stop()
	if checkPinned(run, f, c.metadata, c.custody) != nil {
		return nil, ErrUnavailable
	}
	cmd := exec.CommandContext(run, "/proc/self/fd/3", args...)
	cmd.Args[0] = "cloudflared"
	cmd.Dir = "/"
	cmd.Env = []string{"HOME=/nonexistent-happy-cloudflared", "XDG_CONFIG_HOME=/nonexistent-happy-cloudflared", "PATH=", "LANG=C", "LC_ALL=C"}
	cmd.ExtraFiles = append([]*os.File{f}, files...)
	cmd.Stdin = stdin
	cmd.Stderr = io.Discard
	cmd.WaitDelay = 500 * time.Millisecond
	if prepareProcess(cmd) != nil {
		return nil, ErrUnavailable
	}
	out := &boundedOutput{limit: 32768}
	cmd.Stdout = out
	defer func() { clear(out.Bytes()) }()
	if e = cmd.Start(); e != nil {
		return nil, ErrUnavailable
	}
	if e = joinCommand(cmd); e != nil {
		return nil, ErrUnavailable
	}
	return append([]byte(nil), out.Bytes()...), nil
}

// ValidateIngress invokes only the official local validator. It creates no
// connection, named tunnel, account, credential, route or background process.
func (c *Component) ValidateIngress(ctx context.Context, d Definition) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrInvalid
	}
	raw, e := renderDefinition(d)
	if e != nil {
		return e
	}
	defer clear(raw)
	config, e := sealedConfig(raw)
	if e != nil {
		return ErrUnavailable
	}
	defer config.Close()
	out, e := c.runOffline(ctx, []string{"tunnel", "--config", "/proc/self/fd/4", "ingress", "validate"}, nil, []*os.File{config})
	defer clear(out)
	if e != nil || !bytes.HasSuffix(bytes.TrimSpace(out), []byte("OK")) {
		return ErrUnavailable
	}
	return nil
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.reader.Read(p)
}

func safeExecutableMode(mode os.FileMode) bool {
	return mode.IsRegular() && mode&(os.ModeSetuid|os.ModeSetgid) == 0 && mode.Perm()&0022 == 0 && mode.Perm()&0100 != 0
}
