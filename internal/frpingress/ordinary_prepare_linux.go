//go:build linux && (happy_managed_stcp_owner || !happy_managed_stcp_helper)

package frpingress

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Pins are supplied out of band by the native installer, not by the HTTP
// caller. Order: executable bytes, CA DER, server DER, A DER, B DER.
type ManagedSTCPPreparation struct {
	mu               sync.Mutex
	ctx              context.Context
	dir              *os.File
	path, helperPath string
	pins             [5][32]byte
	plan             *stcpPreparationPlan
	saved            *stcpPreparationPlan
}

type STCPPrepareRequest struct {
	Action  string `json:"action"`
	First   string `json:"first"`
	Second  string `json:"second"`
	Target  string `json:"target"`
	Port    int    `json:"port"`
	Preview string `json:"preview,omitempty"`
	Confirm bool   `json:"confirm,omitempty"`
}

type STCPPrepareResult struct {
	Status   string    `json:"status"`
	Preview  string    `json:"preview,omitempty"`
	First    string    `json:"first,omitempty"`
	Second   string    `json:"second,omitempty"`
	Target   string    `json:"target,omitempty"`
	Port     int       `json:"port,omitempty"`
	Pins     [5]string `json:"pins"`
	Manifest string    `json:"manifest,omitempty"`
	Digest   string    `json:"digest,omitempty"`
}

type stcpPreparationPlan struct {
	owner, session, installation, boot, request [32]byte
	q                                           STCPPrepareRequest
	result                                      STCPPrepareResult
	expiry                                      time.Time
}

func OpenManagedSTCPPreparation(ctx context.Context, dir, pins string) (*ManagedSTCPPreparation, error) {
	bad := ErrRetirementUnavailable
	values := strings.Split(pins, ",")
	if ctx == nil || ctx.Err() != nil || len(values) != 5 || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, bad
	}
	exe, e := os.Executable()
	if e != nil {
		return nil, bad
	}
	m := &ManagedSTCPPreparation{ctx: ctx, path: dir, helperPath: filepath.Join(filepath.Dir(exe), "happy-frp-managed-helper")}
	seen := map[[32]byte]bool{}
	for i, text := range values {
		raw, e := hex.DecodeString(text)
		if e != nil || len(raw) != 32 || hex.EncodeToString(raw) != text || [32]byte(raw) == ([32]byte{}) || seen[[32]byte(raw)] {
			return nil, bad
		}
		m.pins[i] = [32]byte(raw)
		seen[m.pins[i]] = true
	}
	fd, e := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, bad
	}
	m.dir = os.NewFile(uintptr(fd), dir)
	if !m.fresh() {
		m.Close()
		return nil, bad
	}
	return m, nil
}

func (m *ManagedSTCPPreparation) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dir != nil {
		m.dir.Close()
		m.dir = nil
	}
	m.plan = nil
}

func (m *ManagedSTCPPreparation) fresh() bool {
	if m.dir == nil || m.ctx.Err() != nil {
		return false
	}
	info, e := m.dir.Stat()
	path, pe := os.Lstat(m.path)
	if e != nil || pe != nil || !os.SameFile(info, path) {
		return false
	}
	root, e := managedHelperRoot(int(m.dir.Fd()))
	if e != nil {
		return false
	}
	defer root.Close()
	for _, name := range []string{"approved.json", ordinaryPending, ordinaryLock, ordinaryFile} {
		if _, err := root.Lstat(name); !os.IsNotExist(err) {
			return false
		}
	}
	return true
}

// Read only fixed, owner-private regular files from the held directory.
func (m *ManagedSTCPPreparation) read(name string) ([]byte, error) {
	fd, e := unix.Openat(int(m.dir.Fd()), name, unix.O_NOFOLLOW|unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, ErrRetirementUnavailable
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) || st.Size < 1 || st.Size > 16384 {
		return nil, ErrRetirementUnavailable
	}
	raw, e := io.ReadAll(io.LimitReader(f, st.Size+1))
	if e != nil || int64(len(raw)) != st.Size {
		clear(raw)
		return nil, ErrRetirementUnavailable
	}
	return raw, nil
}

func (m *ManagedSTCPPreparation) verifyHelper() bool {
	fd, e := unix.Open(m.helperPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), "happy-frp-managed-helper")
	defer f.Close()
	sealed, e := copyApprovedFRPExecutable(f, m.pins[0])
	if e != nil {
		return false
	}
	return sealed.Close() == nil
}

func (m *ManagedSTCPPreparation) load(b *managedHelperBoot) error {
	bad := ErrRetirementUnavailable
	roots := x509.NewCertPool()
	var ca *x509.Certificate
	keys := map[[32]byte]bool{}
	for i, name := range []string{"ca.crt", "server.crt", "a.crt", "b.crt"} {
		raw, e := m.read(name)
		if e != nil {
			return bad
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || !bytes.Equal(bytes.TrimSpace(raw), bytes.TrimSpace(pem.EncodeToMemory(block))) || len(bytes.TrimSpace(rest)) != 0 || sha256.Sum256(block.Bytes) != m.pins[i+1] {
			return bad
		}
		cert, e := x509.ParseCertificate(block.Bytes)
		if e != nil {
			return bad
		}
		key := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		if keys[key] {
			return bad
		}
		keys[key] = true
		if i == 0 {
			if !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 || cert.CheckSignatureFrom(cert) != nil {
				return bad
			}
			roots.AddCert(cert)
			ca = cert
			b.CA = raw
			continue
		}
		opts := x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if i == 1 {
			opts.KeyUsages[0] = x509.ExtKeyUsageServerAuth
			opts.DNSName = "127.0.0.1"
			b.Cert = raw
		}
		if cert.IsCA || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != opts.KeyUsages[0] || cert.CheckSignatureFrom(ca) != nil {
			return bad
		}
		if chains, e := cert.Verify(opts); e != nil || len(chains) != 1 || len(chains[0]) != 2 {
			return bad
		}
	}
	key, e := m.read("server.key")
	if e != nil {
		return bad
	}
	b.Key = key
	if _, e := tls.X509KeyPair(b.Cert, b.Key); e != nil {
		return bad
	}
	token, e := m.read("token")
	defer clear(token)
	token = bytes.TrimSuffix(token, []byte("\n"))
	if e != nil || len(token) != 64 {
		return bad
	}
	b.Token = string(token)
	return nil
}

// Mirror the native named connector's wire IDs, not display labels.
var stcpProxyName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

func validSTCPProxyName(name string) bool {
	return stcpProxyName.MatchString(name) && name != "happy-peer-stcp" && name != "happy-peer-xtcp" && name != "happy-peer-access"
}

func (m *ManagedSTCPPreparation) render(p *stcpPreparationPlan) ([]byte, error) {
	bad := ErrRetirementUnavailable
	q := p.q
	if !m.fresh() || !validSTCPProxyName(q.First) || !validSTCPProxyName(q.Second) || q.First == q.Second || (q.Target != "a" && q.Target != "b") || q.Port < 1024 || q.Port > 65535 || !m.verifyHelper() {
		return nil, bad
	}
	b := managedHelperBoot{Version: 1, Owner: p.owner, Boot: p.boot, Installation: p.installation, Helper: m.pins[0], Port: q.Port}
	err := m.load(&b)
	defer clear(b.Key)
	if err != nil {
		return nil, bad
	}
	manifest := ordinaryHelperManifest{frpNames: []string{q.First, q.Second}}
	for i, name := range manifest.frpNames {
		derive := func(purpose byte) [32]byte { return sha256.Sum256(append(p.installation[:], purpose, byte(i))) }
		route, service, leaf := derive(1), derive(2), m.pins[3+i]
		manifest.routes = append(manifest.routes, ordinaryAuthorityRoute{route, ordinaryService(service), leaf})
		b.Routes = append(b.Routes, struct {
			Name                 string
			Route, Service, Leaf [32]byte
		}{name, route, service, leaf})
		if (i == 0 && q.Target == "a") || (i == 1 && q.Target == "b") {
			b.Retire.Service = service
		}
	}
	b.Manifest, err = manifest.seal()
	if err != nil {
		return nil, bad
	}
	b.Retire.Version, b.Retire.Request = 1, p.request
	raw, e := json.Marshal(b)
	if e != nil {
		return nil, bad
	}
	parsed, e := parseManagedHelperBoot(bytes.NewReader(raw))
	clear(parsed.Key)
	if e != nil {
		clear(raw)
		return nil, bad
	}
	p.result.Manifest = hex.EncodeToString(b.Manifest[:])
	return raw, nil
}

func (m *ManagedSTCPPreparation) publish(raw []byte, current func() bool) error {
	fd := int(m.dir.Fd())
	name := ".approved-" + rand.Text()
	tmp, e := unix.Openat(fd, name, unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_WRONLY, 0600)
	if e != nil {
		return ErrRetirementUnavailable
	}
	f := os.NewFile(uintptr(tmp), name)
	defer unix.Unlinkat(fd, name, 0)
	n, e := f.Write(raw)
	if e != nil || n != len(raw) || f.Sync() != nil {
		f.Close()
		return ErrRetirementUnavailable
	}
	if f.Close() != nil || !m.fresh() || !current() {
		return ErrRetirementUnavailable
	}
	if unix.Renameat2(fd, name, fd, "approved.json", unix.RENAME_NOREPLACE) != nil {
		return ErrRetirementUnavailable
	}
	return m.dir.Sync()
}

// Prepare never initializes a ledger, changes startup flags or starts a worker.
func (m *ManagedSTCPPreparation) Prepare(ctx context.Context, actor, epoch, session string, q *STCPPrepareRequest, live func() bool) STCPPrepareResult {
	bad := STCPPrepareResult{Status: "refused"}
	m.mu.Lock()
	defer m.mu.Unlock()
	current := func() bool {
		return m.dir != nil && m.ctx.Err() == nil && ctx != nil && ctx.Err() == nil && actor != "" && epoch != "" && session != "" && live != nil && live()
	}
	if !current() {
		return bad
	}
	owner := sha256.Sum256([]byte("happy:frp:owner:v1\x00" + actor + "\x00" + epoch))
	sid := sha256.Sum256([]byte(session))
	if m.saved != nil {
		if q == nil && m.saved.owner == owner && m.saved.session == sid {
			return m.saved.result
		}
		return bad
	}
	view := STCPPrepareResult{Status: "prepare"}
	for i, pin := range m.pins {
		view.Pins[i] = hex.EncodeToString(pin[:])
	}
	if q == nil {
		return view
	}
	if q.Action != "prepare" {
		return bad
	}
	if !q.Confirm {
		if q.Preview != "" {
			return bad
		}
		m.plan = nil
		p := &stcpPreparationPlan{owner: owner, session: sid, q: *q, result: view}
		rand.Read(p.installation[:])
		rand.Read(p.boot[:])
		rand.Read(p.request[:])
		raw, e := m.render(p)
		defer clear(raw)
		if e != nil || !current() {
			return bad
		}
		digest := sha256.Sum256(raw)
		p.result.Status, p.result.Preview, p.result.Digest = "review", rand.Text(), hex.EncodeToString(digest[:])
		p.result.Port, p.result.First, p.result.Second, p.result.Target = q.Port, q.First, q.Second, q.Target
		p.expiry = time.Now().Add(time.Minute)
		m.plan = p
		return p.result
	}
	p := m.plan
	fields := *q
	fields.Preview = ""
	fields.Confirm = false
	if p == nil || p.q != fields || p.owner != owner || p.session != sid || p.result.Preview != q.Preview || !time.Now().Before(p.expiry) {
		return bad
	}
	m.plan = nil
	raw, e := m.render(p)
	defer clear(raw)
	digest := sha256.Sum256(raw)
	if e != nil || hex.EncodeToString(digest[:]) != p.result.Digest || !current() {
		return bad
	}
	if m.publish(raw, func() bool { return current() && time.Now().Before(p.expiry) }) != nil {
		return bad
	}
	p.result.Status, p.result.Preview = "prepared", ""
	m.saved = p
	return p.result
}
