package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"time"

	"happy.local/happy/internal/acmeissuer"
	"happy.local/happy/internal/managementorigin"
)

const ownedDNS01RenewalJournal = "dns01-renewal.jsonl"
const ownedDNS01RenewalRecordLimit = 128 << 10

type ownedDNS01RenewalPlan struct {
	Version            int    `json:"version"`
	Profile            string `json:"profile"`
	ProfileSHA256      string `json:"profileSHA256"`
	CurrentFingerprint string `json:"currentFingerprint"`
	AccountURL         string `json:"accountURL"`
}

type ownedDNS01RenewalPin struct {
	file string
	info os.FileInfo
	size int
	hash [32]byte
}

type OwnedDNS01Renewal struct {
	root          *os.Root
	dir           string
	dirInfo       os.FileInfo
	plan, profile ownedDNS01RenewalPin
	options       acmeissuer.Options
	request       acmeissuer.Request
	intent        acmeissuer.Intent
	origin, input string
	journal       *ownedDNS01Journal
	live          func() bool
}

func (*OwnedDNS01Renewal) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "[private DNS-01 renewal]")
}

func (a *OwnedDNS01Renewal) Close() {
	if a != nil {
		_ = a.root.Close()
	}
}

func readOwnedDNS01Pinned(root *os.Root, name string, size int) ([]byte, ownedDNS01RenewalPin, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, ownedDNS01RenewalPin{}, err
	}
	raw, err := localRead(root, name, size)
	end, other := root.Lstat(name)
	if err != nil || other != nil || len(raw) == 0 || !os.SameFile(info, end) {
		clear(raw)
		return nil, ownedDNS01RenewalPin{}, fail("dns01_renewal_input_changed")
	}
	return raw, ownedDNS01RenewalPin{name, info, size, sha256.Sum256(raw)}, nil
}

func (a *OwnedDNS01Renewal) unchanged(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	now, e := os.Lstat(a.dir)
	if e != nil || !os.SameFile(a.dirInfo, now) {
		return false
	}
	for _, pin := range []ownedDNS01RenewalPin{a.plan, a.profile} {
		raw, got, err := readOwnedDNS01Pinned(a.root, pin.file, pin.size)
		clear(raw)
		if err != nil || !os.SameFile(got.info, pin.info) || got.hash != pin.hash {
			return false
		}
	}
	return (a.journal == nil || a.journal.valid() == nil) && ctx.Err() == nil
}

func (a *OwnedDNS01Renewal) Check(ctx context.Context, i acmeissuer.Intent) error {
	if !reflect.DeepEqual(a.intent, i) || !a.unchanged(ctx) || a.live != nil && !a.live() {
		return acmeissuer.ErrDenied
	}
	return nil
}

// PinOwnedDNS01Renewal enrolls only the exact loaded profile, existing
// account, management hostname and predecessor in a single private plan.
func PinOwnedDNS01Renewal(path, origin, input string) (_ *OwnedDNS01Renewal, err error) {
	bad := fail("dns01_renewal_plan_invalid")
	if runtime.GOOS != "linux" || !filepath.IsAbs(path) || filepath.Clean(path) != path ||
		!filepath.IsAbs(input) || filepath.Clean(input) != input || path == input {
		return nil, bad
	}
	dir := filepath.Dir(path)
	root, e := openLocalPrivateInputRoot(dir)
	if e != nil {
		return nil, bad
	}
	defer func() {
		if err != nil {
			_ = root.Close()
		}
	}()
	info, e := root.Stat(".")
	if e != nil {
		return nil, bad
	}
	raw, planPin, e := readOwnedDNS01Pinned(root, filepath.Base(path), 8<<10)
	defer clear(raw)
	keys := []string{"version", "profile", "profileSHA256", "currentFingerprint", "accountURL"}
	var plan ownedDNS01RenewalPlan
	if _, ke := wolExactObject(raw, keys, keys); e != nil || ke != nil || json.Unmarshal(raw, &plan) != nil ||
		plan.Version != 1 || !validWOLHex(plan.CurrentFingerprint, 64) || !validWOLHex(plan.ProfileSHA256, 64) ||
		plan.Profile == "" || plan.Profile == "." || plan.Profile == ".." || filepath.Base(plan.Profile) != plan.Profile ||
		plan.Profile == planPin.file || plan.Profile == ownedDNS01RenewalJournal || planPin.file == ownedDNS01RenewalJournal ||
		input == filepath.Join(dir, plan.Profile) || input == filepath.Join(dir, ownedDNS01RenewalJournal) {
		return nil, bad
	}
	profileRaw, profilePin, e := readOwnedDNS01Pinned(root, plan.Profile, ownedDNS01ProfileLimit)
	defer clear(profileRaw)
	p, pe := decodeOwnedDNS01(profileRaw)
	u, ue := managementorigin.Parse(origin)
	if e != nil || pe != nil || ue != nil || u.Hostname() != p.Name || strings.HasPrefix(p.Name, "*.") ||
		plan.ProfileSHA256 != hex.EncodeToString(profilePin.hash[:]) {
		return nil, bad
	}
	options, leaf, e := ownedDNS01IssuerOptions(p)
	if e != nil {
		return nil, bad
	}
	id := "dns01-renewal-" + hex.EncodeToString(planPin.hash[:])
	a := &OwnedDNS01Renewal{root: root, dir: dir, dirInfo: info, plan: planPin, profile: profilePin, origin: origin, input: input}
	a.options = options
	a.options.Authority = a
	a.request = acmeissuer.Request{ID: id, Binding: acmeissuer.Binding{Owner: "local-owner", Session: id, Revision: 1}, Names: []string{p.Name}, LeafKey: leaf, PreviousFingerprint: plan.CurrentFingerprint}
	a.intent, e = acmeissuer.OwnedDNS01RenewalIntent(a.options, a.request, plan.AccountURL)
	if e != nil || !a.unchanged(context.Background()) {
		return nil, bad
	}
	return a, nil
}

func (a *OwnedDNS01Renewal) readJournal() (*ownedDNS01Journal, error) {
	raw, pin, err := readOwnedDNS01Pinned(a.root, ownedDNS01RenewalJournal, ownedDNS01RenewalRecordLimit)
	if err != nil {
		return nil, err
	}
	j := &ownedDNS01Journal{name: pin.file, root: a.root, inode: pin.info, expected: raw}
	lines := bytes.Split(raw, []byte{'\n'})
	if len(lines) != 7 || len(lines[6]) != 0 {
		return nil, acmeissuer.ErrUnknown
	}
	for _, line := range lines[:6] {
		var r acmeissuer.Record
		if len(line) > 96<<10 || json.Unmarshal(line, &r) != nil {
			return nil, acmeissuer.ErrUnknown
		}
		canon, e := json.Marshal(r)
		if e != nil || !bytes.Equal(canon, line) {
			return nil, acmeissuer.ErrUnknown
		}
		j.records = append(j.records, r)
	}
	return j, j.valid()
}

// Load pins the predecessor, or the exact previously issued successor on
// restart. A fenced attempt never makes the current verified leaf unavailable
// solely because its outcome could not be determined.
func (a *OwnedDNS01Renewal) Load(ctx context.Context) (*ManagementTLS, error) {
	m, err := LoadReloadableManagementTLS(a.input, a.origin)
	if err != nil {
		return nil, err
	}
	if hex.EncodeToString(m.leaf[:]) == a.intent.PreviousFingerprint && a.unchanged(ctx) {
		return m, nil
	}
	j, err := a.readJournal()
	if err == nil {
		a.journal = j
		proof, e := acmeissuer.RestoreOwnedDNS01Renewal(ctx, j, a, a.intent, a.options.IssuerRoots)
		if result, ok := proof.ReplacementFor(a.intent.PreviousFingerprint); e == nil && ok &&
			result.Fingerprint == hex.EncodeToString(m.leaf[:]) {
			return m, nil
		}
	}
	m.Close()
	return nil, fail("dns01_renewal_unapproved_current_leaf")
}

func (a *OwnedDNS01Renewal) Run(ctx context.Context, m *ManagementTLS) (bool, error) {
	if a == nil || ctx == nil || ctx.Err() != nil || m == nil || m.source != a.input || m.origin != a.origin ||
		m.host != a.request.Names[0] || m.approvedLeaf != nil {
		return false, acmeissuer.ErrDenied
	}
	if hex.EncodeToString(m.leaf[:]) != a.intent.PreviousFingerprint {
		// Load already verified that this is the sole authorized successor.
		return false, nil
	}
	pin := m.last
	raw, e := readLocalPrivateInput(m.source, 96<<10)
	defer clear(raw)
	if e != nil || sha256.Sum256(raw) != pin {
		return false, acmeissuer.ErrDenied
	}
	_, k, certs, e := managementTLSMaterial(raw, m.host)
	clear(k)
	if e != nil || acmeVaultSPKI(certs[0].PublicKey) != a.intent.LeafSPKI {
		return false, acmeissuer.ErrDenied
	}
	chain := make([][]byte, len(certs))
	for i, certificate := range certs {
		chain[i] = certificate.Raw
	}
	window := observedCertificateRenewalWindow(certs[0], time.Now())
	if window == nil {
		return false, acmeissuer.ErrDenied
	}
	activeUnchanged := func() bool {
		current, e := readLocalPrivateInput(m.source, 96<<10)
		defer clear(current)
		return e == nil && sha256.Sum256(current) == pin && time.Now().Before(m.expiry)
	}
	a.live = activeUnchanged
	defer func() { a.live = nil }()
	activate := func(proof acmeissuer.VerifiedRenewal) (bool, error) {
		return m.activateVerifiedRenewal(a.intent.PreviousFingerprint, proof, func() bool {
			return a.Check(ctx, a.intent) == nil
		})
	}
	j, load := a.readJournal()
	if !errors.Is(load, os.ErrNotExist) {
		if load != nil {
			return false, acmeissuer.ErrUnknown
		}
		a.journal = j
		proof, e := acmeissuer.RestoreOwnedDNS01Renewal(ctx, j, a, a.intent, a.options.IssuerRoots)
		if e != nil {
			return false, e
		}
		return activate(proof)
	}
	scheduler := nativeACMESchedule{due: window.StartsAt, expiry: m.expiry}
	return scheduler.run(ctx, m.expiry, time.Now, func(ctx context.Context, d time.Duration) error {
		return waitNativeACMESchedule(ctx, min(d, time.Second))
	}, func() bool { return a.Check(ctx, a.intent) == nil }, func(ctx context.Context) (bool, error) {
		f, e := a.root.OpenFile(ownedDNS01RenewalJournal, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return false, acmeissuer.ErrUnknown
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !localPrivateFile(f, info) || f.Sync() != nil || syncOwnedDNSDir(a.root) != nil {
			return false, acmeissuer.ErrUnknown
		}
		a.journal = &ownedDNS01Journal{name: ownedDNS01RenewalJournal, f: f, root: a.root, inode: info}
		o := a.options
		o.Journal, o.Broker = a.journal, acmeissuer.NewBroker()
		c, e := acmeissuer.NewOwnedDNS01Renewal(o, a.request, chain, a.intent.DNS01AccountURL)
		if e != nil {
			return false, e
		}
		defer c.Close()
		proof, e := c.RenewVerifiedWhenDue(ctx, a.request)
		if e != nil {
			return false, e
		}
		return activate(proof)
	})
}
