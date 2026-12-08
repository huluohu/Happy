package core

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"time"

	"happy.local/happy/internal/acmeissuer"
	"happy.local/happy/internal/managementorigin"
)

const ownedDNS01RenewalJournal = "dns01-renewal.jsonl"
const ownedDNS01SecondRenewalJournal = "dns01-renewal-2.jsonl"
const ownedDNS01RenewalRecordLimit = 128 << 10
const ownedDNS01MaxGrantGenerations = 12

type ownedDNS01RenewalPlan struct {
	Version            int        `json:"version"`
	Profile            string     `json:"profile"`
	ProfileSHA256      string     `json:"profileSHA256"`
	CurrentFingerprint string     `json:"currentFingerprint"`
	AccountURL         string     `json:"accountURL"`
	GrantExpires       *time.Time `json:"grantExpires,omitempty"`
}

func (p ownedDNS01RenewalPlan) generationLimit(private bool) int {
	if p.Version == 3 {
		if !private || p.GrantExpires == nil || p.GrantExpires.IsZero() {
			return 0
		}
		return ownedDNS01MaxGrantGenerations
	}
	if (p.Version == 1 || p.Version == 2) && p.GrantExpires == nil {
		return p.Version
	}
	return 0
}

type ownedDNS01RenewalPin struct {
	file string
	info os.FileInfo
	size int
	hash [32]byte
}

type OwnedDNS01Renewal struct {
	root            *os.Root
	dir             string
	dirInfo         os.FileInfo
	plan, profile   ownedDNS01RenewalPin
	options         acmeissuer.Options
	request         acmeissuer.Request
	intent          acmeissuer.Intent
	origin, input   string
	dnsAddress      string
	journal         *ownedDNS01Journal
	past            []*ownedDNS01Journal
	maxGenerations  int
	grantExpires    time.Time
	rolling         bool
	privatePeer     bool
	finished        bool
	live            func() bool
	siteAuthority   func() bool
	afterActivation func(context.Context, string, time.Time, acmeissuer.VerifiedRenewal)
	beforeWait      func()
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
	if ctx.Err() != nil || a.siteAuthority != nil && !a.siteAuthority() {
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
	for _, previous := range a.past {
		if previous.valid() != nil {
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

func (a *OwnedDNS01Renewal) orderAllowedAt(now time.Time) bool {
	return a.grantExpires.IsZero() || now.Before(a.grantExpires)
}

// The deadline fences order effects, not read-only recovery of installed TLS.
type ownedDNS01OrderAuthority struct{ renewal *OwnedDNS01Renewal }

func (a ownedDNS01OrderAuthority) Check(ctx context.Context, i acmeissuer.Intent) error {
	if !a.renewal.orderAllowedAt(time.Now()) {
		return acmeissuer.ErrDenied
	}
	return a.renewal.Check(ctx, i)
}

// PinOwnedDNS01Renewal enrolls only the exact loaded profile, existing
// account, management hostname and predecessor in a single private plan.
// Version 2 explicitly opts into one subsequent generation. An owner
// deadline on version 3 belongs only to managed private Compose.
func PinOwnedDNS01Renewal(path, origin, input string) (*OwnedDNS01Renewal, error) {
	return pinOwnedDNS01Renewal(path, origin, input, nil)
}

type privateDNS01RenewalScope struct {
	network, management netip.Prefix
}

func (scope *privateDNS01RenewalScope) options(p ownedDNS01Profile) (acmeissuer.Options, crypto.Signer, error) {
	if scope == nil {
		return ownedDNS01IssuerOptions(p)
	}
	cap, e := acmeissuer.NewPrivatePairedDNS01(p.issuerProfile(), p.Directory, p.CAAddress, scope.network, scope.management)
	if e != nil {
		return acmeissuer.Options{}, nil, fail("dns01_profile_invalid")
	}
	return ownedDNS01Options(p, cap)
}

func pinOwnedDNS01Renewal(path, origin, input string, scope *privateDNS01RenewalScope) (_ *OwnedDNS01Renewal, err error) {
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
	fields, ke := wolExactObject(raw, append(keys, "grantExpires"), keys)
	_, grantField := fields["grantExpires"]
	if e != nil || ke != nil || json.Unmarshal(raw, &plan) != nil ||
		grantField != (plan.Version == 3) || plan.generationLimit(scope != nil) == 0 || !validWOLHex(plan.CurrentFingerprint, 64) || !validWOLHex(plan.ProfileSHA256, 64) ||
		plan.Profile == "" || plan.Profile == "." || plan.Profile == ".." || filepath.Base(plan.Profile) != plan.Profile ||
		plan.Profile == planPin.file || ownedDNS01RenewalJournalName(plan.Profile) || ownedDNS01RenewalJournalName(planPin.file) ||
		input == filepath.Join(dir, plan.Profile) || filepath.Dir(input) == dir && ownedDNS01RenewalJournalName(filepath.Base(input)) {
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
	options, leaf, e := scope.options(p)
	if e != nil {
		return nil, bad
	}
	id := "dns01-renewal-" + hex.EncodeToString(planPin.hash[:])
	a := &OwnedDNS01Renewal{root: root, dir: dir, dirInfo: info, plan: planPin, profile: profilePin, origin: origin, input: input, dnsAddress: p.DNSAddress, rolling: plan.Version >= 2, privatePeer: scope != nil, maxGenerations: plan.generationLimit(scope != nil)}
	if plan.GrantExpires != nil {
		a.grantExpires = *plan.GrantExpires
	}
	a.options = options
	a.options.Authority = a
	a.request = acmeissuer.Request{ID: id, Binding: acmeissuer.Binding{Owner: "local-owner", Session: id, Revision: 1}, Names: options.DNS01.Names(), LeafKey: leaf, PreviousFingerprint: plan.CurrentFingerprint}
	a.intent, e = acmeissuer.OwnedDNS01RenewalIntent(a.options, a.request, plan.AccountURL, "")
	if e != nil || !a.unchanged(context.Background()) {
		return nil, bad
	}
	return a, nil
}

func ownedDNS01RenewalJournalName(name string) bool {
	return name == ownedDNS01RenewalJournal || (strings.HasPrefix(name, "dns01-renewal-") && strings.HasSuffix(name, ".jsonl"))
}

func ownedDNS01GenerationJournal(generation int) string {
	switch generation {
	case 1:
		return ownedDNS01RenewalJournal
	case 2:
		return ownedDNS01SecondRenewalJournal
	default:
		return "dns01-renewal-" + strconv.Itoa(generation) + ".jsonl"
	}
}

func (a *OwnedDNS01Renewal) journalName() string {
	return ownedDNS01GenerationJournal(len(a.past) + 1)
}

// A missing current journal with a surviving later generation is not
// authorization to reissue anything. Do not repair a gap by doing network I/O.
func (a *OwnedDNS01Renewal) laterJournalsAbsent(ctx context.Context) bool {
	for n := len(a.past) + 2; n <= a.maxGenerations; n++ {
		if _, err := a.root.Lstat(ownedDNS01GenerationJournal(n)); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return ctx.Err() == nil
}

func (a *OwnedDNS01Renewal) readJournal() (*ownedDNS01Journal, error) {
	raw, pin, err := readOwnedDNS01Pinned(a.root, a.journalName(), ownedDNS01RenewalRecordLimit)
	if err != nil {
		return nil, err
	}
	j := &ownedDNS01Journal{name: pin.file, root: a.root, inode: pin.info, expected: raw}
	lines := bytes.Split(raw, []byte{'\n'})
	records := a.recordCount()
	if len(lines) != records+1 || len(lines[records]) != 0 {
		return nil, acmeissuer.ErrUnknown
	}
	for _, line := range lines[:records] {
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

// restore requires the disk record even after an in-memory issuance. The
// durable association of the request, active leaf and order is the only
// authority for moving to the next journal.
func (a *OwnedDNS01Renewal) restore(ctx context.Context, historical bool) (acmeissuer.Result, error) {
	j := a.journal
	if j == nil {
		var err error
		j, err = a.readJournal()
		if err != nil {
			return acmeissuer.Result{}, err
		}
		a.journal = j
	}
	proof, err := a.restoreProof(ctx, j, historical)
	if err != nil {
		return acmeissuer.Result{}, err
	}
	result, ok := proof.LinkFor(a.request.PreviousFingerprint)
	if !ok {
		return acmeissuer.Result{}, acmeissuer.ErrUnknown
	}
	return result, nil
}

func (a *OwnedDNS01Renewal) restoreProof(ctx context.Context, j *ownedDNS01Journal, historical bool) (acmeissuer.VerifiedRenewal, error) {
	if a.privatePeer {
		return a.options.DNS01.RestorePrivateRenewal(ctx, j, a, a.intent, a.options.IssuerRoots, historical)
	}
	if historical {
		return acmeissuer.RestoreArchivedOwnedDNS01Renewal(ctx, j, a, a.intent, a.options.IssuerRoots)
	}
	return acmeissuer.RestoreOwnedDNS01Renewal(ctx, j, a, a.intent, a.options.IssuerRoots)
}

func (a *OwnedDNS01Renewal) recordCount() int { return 2 + 4*len(a.intent.Names) }

func (a *OwnedDNS01Renewal) advance(ctx context.Context, result acmeissuer.Result) error {
	if len(a.past)+1 >= a.maxGenerations || a.journal == nil || a.Check(ctx, a.intent) != nil ||
		len(a.journal.records) != a.recordCount() || a.journal.records[a.recordCount()-1].Fingerprint != result.Fingerprint ||
		result.Fingerprint == a.request.PreviousFingerprint {
		return acmeissuer.ErrDenied
	}
	next := a.request
	next.PreviousFingerprint = result.Fingerprint
	next.ID = next.Binding.Session + "-" + strconv.Itoa(len(a.past)+2)
	next.Binding.Revision++
	intent, err := acmeissuer.OwnedDNS01RenewalIntent(a.options, next, a.intent.DNS01AccountURL, a.journal.records[a.recordCount()-1].OrderURL)
	if err != nil {
		return err
	}
	a.past = append(a.past, a.journal)
	a.journal, a.request, a.intent = nil, next, intent
	return nil
}

// Load pins the enrolled predecessor, or a successor proven by the complete
// ordered lineage. It never opens a CA connection. The last installed valid
// leaf remains available if the next attempt is absent or outcome-unknown.
func (a *OwnedDNS01Renewal) Load(ctx context.Context) (*ManagementTLS, error) {
	m, err := LoadReloadableManagementTLS(a.input, a.origin)
	if err != nil {
		return nil, err
	}
	leaf := hex.EncodeToString(m.leaf[:])
	if leaf == a.intent.PreviousFingerprint && a.unchanged(ctx) {
		return m, nil
	}
	for {
		canAdvance := len(a.past)+1 < a.maxGenerations
		result, err := a.restore(ctx, canAdvance)
		if err != nil {
			break
		}
		if !canAdvance {
			if result.Fingerprint == leaf {
				a.finished = true
				return m, nil
			}
			break
		}
		if a.advance(ctx, result) != nil {
			break
		}
		if result.Fingerprint == leaf {
			return m, nil
		}
	}
	m.Close()
	return nil, fail("dns01_renewal_unapproved_current_leaf")
}

func (a *OwnedDNS01Renewal) Run(ctx context.Context, m *ManagementTLS) (bool, error) {
	if a == nil || ctx == nil || ctx.Err() != nil || m == nil || m.source != a.input || m.origin != a.origin ||
		m.host != a.request.Names[len(a.request.Names)-1] || m.approvedLeaf != nil {
		return false, acmeissuer.ErrDenied
	}
	if a.finished {
		return false, nil
	}
	if !a.grantExpires.IsZero() {
		var stop context.CancelFunc
		ctx, stop = context.WithDeadline(ctx, a.grantExpires)
		defer stop()
	}
	changed := false
	for {
		ran, err := a.runGeneration(ctx, m)
		changed = changed || ran
		if err != nil || !ran || len(a.past)+1 >= a.maxGenerations {
			return changed, err
		}
		result, err := a.restore(ctx, false)
		if err != nil {
			return changed, err
		}
		if result.Fingerprint != hex.EncodeToString(m.leaf[:]) || a.advance(ctx, result) != nil {
			return changed, acmeissuer.ErrUnknown
		}
	}
}

func (a *OwnedDNS01Renewal) runGeneration(ctx context.Context, m *ManagementTLS) (bool, error) {
	authority := ownedDNS01OrderAuthority{a}
	if ctx.Err() != nil || !a.orderAllowedAt(time.Now()) || hex.EncodeToString(m.leaf[:]) != a.intent.PreviousFingerprint {
		return false, acmeissuer.ErrDenied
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
		previous := a.intent.PreviousFingerprint
		m.mu.RLock()
		previousExpiry := m.expiry
		m.mu.RUnlock()
		changed, err := m.activateVerifiedRenewal(previous, proof, func() bool {
			return authority.Check(ctx, a.intent) == nil
		})
		if err == nil && changed && a.afterActivation != nil {
			a.afterActivation(ctx, previous, previousExpiry, proof)
		}
		return changed, err
	}
	j, load := a.readJournal()
	if !errors.Is(load, os.ErrNotExist) {
		if load != nil {
			return false, acmeissuer.ErrUnknown
		}
		a.journal = j
		proof, e := a.restoreProof(ctx, j, false)
		if e != nil {
			return false, e
		}
		return activate(proof)
	}
	if !a.laterJournalsAbsent(ctx) {
		return false, acmeissuer.ErrUnknown
	}
	scheduler := nativeACMESchedule{due: window.StartsAt, expiry: m.expiry}
	return scheduler.run(ctx, m.expiry, time.Now, func(ctx context.Context, d time.Duration) error {
		if a.beforeWait != nil {
			a.beforeWait()
		}
		return waitNativeACMESchedule(ctx, min(d, time.Second))
	}, func() bool { return authority.Check(ctx, a.intent) == nil }, func(ctx context.Context) (bool, error) {
		if !a.laterJournalsAbsent(ctx) || authority.Check(ctx, a.intent) != nil {
			return false, acmeissuer.ErrUnknown
		}
		name := a.journalName()
		f, e := a.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return false, acmeissuer.ErrUnknown
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !localPrivateFile(f, info) || f.Sync() != nil || syncOwnedDNSDir(a.root) != nil {
			return false, acmeissuer.ErrUnknown
		}
		a.journal = &ownedDNS01Journal{name: name, f: f, root: a.root, inode: info}
		o := a.options
		o.Journal, o.Broker, o.Authority = a.journal, acmeissuer.NewBroker(), authority
		c, e := acmeissuer.NewOwnedDNS01Renewal(o, a.request, chain, a.intent.DNS01AccountURL, a.intent.DNS01PreviousOrderURL)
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
