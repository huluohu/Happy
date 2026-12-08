package core

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"happy.local/happy/internal/acmeissuer"
)

const composePairIndex = "selection.json"

type ComposePairRenewalRequest struct {
	Action       string `json:"action"`
	Listen       string `json:"listen,omitempty"`
	Apex         string `json:"apex,omitempty"`
	Child        string `json:"child,omitempty"`
	IssuerSubnet string `json:"issuerSubnet,omitempty"`
	Account      string `json:"accountURL,omitempty"`
	RenewalDays  int    `json:"renewalDays,omitempty"`
	Profile      string `json:"profileJSON,omitempty"`
	ReceiveKey   string `json:"receiverKeyPEM,omitempty"`
	Token        string `json:"token,omitempty"`
	Confirm      bool   `json:"confirm,omitempty"`
}

type ComposePairRenewalReview struct {
	Token        string     `json:"token"`
	Listen       string     `json:"listen"`
	Hosts        []string   `json:"hosts"`
	Leaf         string     `json:"leafSHA256"`
	Directory    string     `json:"directory"`
	CA           string     `json:"caAddress"`
	DNS          string     `json:"dnsAddress"`
	TransportPin string     `json:"transportRootSHA256"`
	IssuerPin    string     `json:"issuerRootSHA256"`
	Until        time.Time  `json:"expires"`
	GrantExpires *time.Time `json:"grantExpires,omitempty"`
	MaxRenewals  int        `json:"maxRenewals,omitempty"`
}
type ComposePairRenewalSetup struct {
	Phase  string                    `json:"phase"`
	Review *ComposePairRenewalReview `json:"review,omitempty"`
}

type composePairDisk struct {
	Epoch      string   `json:"epoch"`
	Listen     string   `json:"listen"`
	Apex       string   `json:"apex"`
	Child      string   `json:"child"`
	Network    string   `json:"issuerSubnet"`
	Management string   `json:"managementSubnet"`
	Grant      [32]byte `json:"approvedRules"`
}
type composePairDraft struct {
	actor, session      string
	authority           *principalAuthority
	version             uint64
	disk                composePairDisk
	review              ComposePairRenewalReview
	profile, leaf, plan []byte
}

func (*composePairDraft) String() string   { return "[private paired renewal draft]" }
func (*composePairDraft) GoString() string { return "[private paired renewal draft]" }
func (d *composePairDraft) clear() {
	if d != nil {
		clear(d.profile)
		clear(d.leaf)
		clear(d.plan)
	}
}

type composePairManager struct {
	root         *os.Root
	dir, epoch   string
	ctx          context.Context
	draft        *composePairDraft
	mappingDraft *composeMappingDraft
	grantDraft   *composePairGrantExtensionDraft
	selected     string
	unknown      bool
}

func (g *Gateway) composePairRoutesLocked(d composePairDisk) (map[string][32]byte, error) {
	_, port, _ := net.SplitHostPort(d.Listen)
	label, direct := strings.CutSuffix(d.Child, "."+d.Apex)
	if !validNativeAutoRenewalBind(d.Listen) || port == strconv.Itoa(g.managementPort) || !direct ||
		label == "" || strings.Contains(label, ".") || !strings.HasSuffix(d.Apex, ".test") {
		return nil, fail("frontend_acme_admission_denied")
	}
	rules, hosts, targets := map[string][32]byte{}, map[string]bool{}, map[string]bool{}
	for _, s := range g.state.Services {
		if s.Listen != d.Listen {
			continue
		}
		host, routePort, e := net.SplitHostPort(s.HTTPHost)
		_, targetPort, _ := net.SplitHostPort(s.Target)
		if e != nil || routePort != port || host != d.Apex && host != d.Child || hosts[host] || targets[s.Target] ||
			s.Kind != "http" || !s.Enabled || s.FrontendProtocol != "https" || s.HTTPPlaintext != nil || s.Network != nil ||
			s.BackendPool != nil || s.BackendDNS != nil || s.WebSocket || !validNativeAutoRenewalBind(s.Target) ||
			s.Target == d.Listen || targetPort == strconv.Itoa(g.managementPort) {
			return nil, fail("frontend_acme_admission_denied")
		}
		raw, e := json.Marshal(s)
		if e != nil {
			return nil, fail("frontend_acme_admission_denied")
		}
		rules[s.Name], hosts[host], targets[s.Target] = sha256.Sum256(raw), true, true
	}
	if len(hosts) != 2 || len(rules) != 2 {
		return nil, fail("frontend_acme_admission_denied")
	}
	return rules, nil
}

func (g *Gateway) composePairApprovalLocked(d composePairDisk) (frontendTLSPolicy, Spec, map[string][32]byte, [32]byte, error) {
	bad := fail("frontend_acme_admission_denied")
	rules, err := g.composePairRoutesLocked(d)
	rows := g.frontendPoliciesLocked(d.Listen)
	if err != nil || len(rows) != 1 {
		return frontendTLSPolicy{}, Spec{}, nil, [32]byte{}, bad
	}
	r := rows[0]
	if !r.Enabled || r.Pending || r.ManualCustody != "" || len(r.HTTPHosts) != 0 || len(r.RedirectHosts) != 0 || len(r.Hosts) != 2 ||
		!slices.Contains(r.Hosts, d.Apex) || !slices.Contains(r.Hosts, d.Child) {
		return r, Spec{}, nil, [32]byte{}, bad
	}
	confirmed := false
	for _, j := range g.state.Jobs {
		if j.ID == r.JobID && j.Operation == frontendTLSOperation && j.Status == "succeeded" && j.Version == r.Revision {
			confirmed = true
			break
		}
	}
	cert, err := g.frontendCertificateLocked(r.Certificate)
	if !confirmed || err != nil || cert.CertificateSHA256 != r.CertificateSHA256 {
		return r, Spec{}, nil, [32]byte{}, bad
	}
	raw, err := json.Marshal(struct {
		Policy frontendTLSPolicy
		Rules  map[string][32]byte
	}{r, rules})
	if err != nil {
		return r, Spec{}, nil, [32]byte{}, bad
	}
	return r, cert, rules, sha256.Sum256(raw), nil
}

// The runtime supplies the already recognized private HTTPS management
// network. The browser cannot add a capability to a plaintext installation.
func (g *Gateway) ConfigureComposePairRenewal(ctx context.Context, data string, network netip.Prefix) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if runtime.GOOS != "linux" || ctx == nil || ctx.Err() != nil || g.closed || g.composePair != nil ||
		g.state.Identity == nil || g.state.WriteBlocked || g.privateNetworkBlocked ||
		!network.IsValid() || network != g.managementNetwork || !filepath.IsAbs(data) || filepath.Dir(g.path) != data {
		return
	}
	parent, err := openLocalPrivateInputRoot(data)
	if err != nil {
		return
	}
	defer parent.Close()
	const name = "paired-frontend-renewal"
	if err := parent.Mkdir(name, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return
	}
	if syncOwnedDNSDir(parent) != nil {
		return
	}
	dir := filepath.Join(data, name)
	root, err := openLocalPrivateInputRoot(dir)
	if err != nil {
		return
	}
	c := &composePairManager{ctx: ctx, dir: dir, root: root, epoch: g.state.Identity.Epoch()}
	g.composePair = c
	raw, err := localRead(root, composePairIndex, 256)
	defer clear(raw)
	if err != nil {
		c.unknown = true
		return
	}
	if raw == nil {
		f, err := root.Open(".")
		if err != nil {
			c.unknown = true
			return
		}
		names, scanErr := f.Readdirnames(1)
		f.Close()
		c.unknown = len(names) != 0 || scanErr != io.EOF
		return
	}
	var id string
	if json.Unmarshal(raw, &id) != nil || !frontendHex(id, 24) || g.loadComposePairLocked(c, id) != nil {
		c.unknown = true
		return
	}
	c.selected = id
}

func (g *Gateway) closeComposePairLocked() {
	if c := g.composePair; c != nil {
		c.draft.clear()
		c.root.Close()
	}
}

func (g *Gateway) composePairStatusLocked() ComposePairRenewalSetup {
	c := g.composePair
	phase := "unavailable"
	if c != nil && g.state.Identity != nil && c.epoch == g.state.Identity.Epoch() && c.ctx.Err() == nil {
		switch {
		case c.unknown || g.state.WriteBlocked:
			phase = "unknown"
		case c.selected != "":
			phase = "configured"
		default:
			phase = "ready"
		}
	}
	return ComposePairRenewalSetup{Phase: phase}
}

func (g *Gateway) ReadComposePairRenewal(p Principal) (ComposePairRenewalSetup, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.frontendTLSOwnerLocked(p); e != nil {
		return ComposePairRenewalSetup{}, e
	}
	return g.composePairStatusLocked(), nil
}

func (g *Gateway) ManageComposePairRenewal(p Principal, in ComposePairRenewalRequest) (ComposePairRenewalSetup, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.frontendTLSOwnerLocked(p); e != nil {
		return ComposePairRenewalSetup{}, e
	}
	if g.composePairStatusLocked().Phase != "ready" || g.nativeSharedTLS != nil {
		return ComposePairRenewalSetup{}, fail("config_conflict")
	}
	c := g.composePair
	status := g.composePairStatusLocked()
	if in.Action == "preview" || in.Action == "preview-receiver" {
		if in.Token != "" || in.Confirm {
			return status, fail("invalid_input")
		}
		d, e := g.previewComposePairLocked(p, in, c.epoch)
		if e != nil {
			return status, e
		}
		c.draft.clear()
		c.draft = d
		r := d.review
		r.Hosts = slices.Clone(r.Hosts)
		status.Review = &r
		return status, nil
	}
	d := c.draft
	if in.Profile != "" || in.ReceiveKey != "" || in.Account != "" || in.RenewalDays != 0 || in.IssuerSubnet != "" || in.Listen != "" || in.Apex != "" || in.Child != "" ||
		d == nil || d.authority != p.authority || d.actor != p.Actor || d.session != p.Session || d.review.Token != in.Token ||
		d.version != g.state.Version || !g.now().Before(d.review.Until) {
		return status, fail("approval_binding")
	}
	if in.Action == "cancel" && !in.Confirm {
		c.draft = nil
		d.clear()
		return status, nil
	}
	if in.Action != "install" || !in.Confirm {
		return status, fail("confirmation_required")
	}
	c.draft = nil
	defer d.clear()
	if _, _, _, hash, e := g.composePairApprovalLocked(d.disk); e != nil || hash != d.disk.Grant {
		return status, fail("config_conflict")
	}
	if e := g.installComposePairLocked(c, d); e != nil {
		return g.composePairStatusLocked(), e
	}
	return g.composePairStatusLocked(), nil
}

func composePairGrantExpiry(now time.Time, days int) (*time.Time, bool) {
	if days < 0 || days > 730 {
		return nil, false
	}
	if days == 0 {
		return nil, true
	}
	expires := now.UTC().Add(time.Duration(days) * 24 * time.Hour)
	return &expires, true
}

func (g *Gateway) previewComposePairLocked(p Principal, in ComposePairRenewalRequest, epoch string) (*composePairDraft, error) {
	bad := fail("frontend_acme_admission_denied")
	cfg := composePairDisk{Epoch: epoch, Listen: in.Listen, Apex: in.Apex, Child: in.Child, Network: in.IssuerSubnet, Management: g.managementNetwork.String()}
	r, cert, _, hash, err := g.composePairApprovalLocked(cfg)
	if err != nil {
		return nil, bad
	}
	cfg.Grant = hash
	if in.Action == "preview-receiver" {
		if in.Profile != "" || in.Account != "" || in.IssuerSubnet != "" || in.RenewalDays != 0 || len(in.ReceiveKey) == 0 || len(in.ReceiveKey) > 24<<10 {
			return nil, bad
		}
		leaf, _ := json.Marshal(map[string]string{"certificatePEM": cert.CertificatePEM, "privateKeyPEM": in.ReceiveKey})
		m, err := g.composePairReceiverMaterial(cfg, r, cert, leaf, true)
		if err != nil {
			clear(leaf)
			return nil, err
		}
		m.Close()
		review := ComposePairRenewalReview{Token: NewID(), Listen: cfg.Listen, Hosts: []string{cfg.Apex, cfg.Child}, Leaf: r.LeafSHA256, Until: g.now().Add(3 * time.Minute)}
		return &composePairDraft{actor: p.Actor, session: p.Session, authority: p.authority, version: g.state.Version, disk: cfg, review: review, leaf: leaf}, nil
	}
	if in.ReceiveKey != "" || len(in.Profile) == 0 || len(in.Profile) > 48<<10 || len(in.Account) > 2048 {
		return nil, bad
	}
	grantExpires, validDuration := composePairGrantExpiry(g.now(), in.RenewalDays)
	if !validDuration {
		return nil, bad
	}
	profile := []byte(in.Profile)
	valid := false
	defer func() {
		if !valid {
			clear(profile)
		}
	}()
	input, err := decodeOwnedDNS01(profile)
	network, ne := netip.ParsePrefix(in.IssuerSubnet)
	if err != nil || ne != nil || network.String() != in.IssuerSubnet || input.Name != cfg.Apex || input.Version != 2 {
		return nil, bad
	}
	scopedOptions, leafKey, err := (&privateDNS01RenewalScope{network, g.managementNetwork}).options(input)
	if err != nil {
		return nil, bad
	}
	if _, e := acmeissuer.OwnedDNS01RenewalIntent(scopedOptions, acmeissuer.Request{ID: "private-preview", Binding: acmeissuer.Binding{Owner: "local-owner", Session: "private-preview", Revision: 1}, Names: scopedOptions.DNS01.Names(), LeafKey: leafKey, PreviousFingerprint: r.LeafSHA256}, in.Account, ""); e != nil {
		return nil, bad
	}
	leaf, _ := json.Marshal(map[string]string{"certificatePEM": cert.CertificatePEM, "privateKeyPEM": input.LeafKeyPEM})
	_, port, _ := net.SplitHostPort(cfg.Listen)
	m, e := initializeManagementTLS(leaf, "https://"+net.JoinHostPort(cfg.Apex, port), "private-preview", g.now())
	if e != nil {
		clear(leaf)
		return nil, bad
	}
	defer m.Close()
	if hex.EncodeToString(m.leaf[:]) != r.LeafSHA256 || !verifyPairedWebsiteLeaf(leaf, m.leaf, scopedOptions.IssuerRoots, cfg.Apex, cfg.Child) {
		clear(leaf)
		return nil, bad
	}
	approved := ownedDNS01RenewalPlan{Version: 2, Profile: "issuer.json", ProfileSHA256: certificateHash(profile), CurrentFingerprint: r.LeafSHA256, AccountURL: in.Account}
	if grantExpires != nil {
		approved.Version = 3
		approved.GrantExpires = grantExpires
	}
	plan, _ := json.Marshal(approved)
	review := ComposePairRenewalReview{Token: NewID(), Listen: cfg.Listen, Hosts: []string{cfg.Apex, cfg.Child}, Leaf: r.LeafSHA256,
		Directory: input.Directory, CA: input.CAAddress, DNS: input.DNSAddress, TransportPin: certificateHash([]byte(input.TransportRootPEM)),
		IssuerPin: certificateHash([]byte(input.IssuerRootPEM)), Until: g.now().Add(3 * time.Minute),
		GrantExpires: grantExpires, MaxRenewals: approved.generationLimit(true)}
	valid = true
	return &composePairDraft{actor: p.Actor, session: p.Session, authority: p.authority, version: g.state.Version,
		disk: cfg, review: review, profile: profile, leaf: leaf, plan: plan}, nil
}

func writeComposePairFile(root *os.Root, name string, raw []byte) error {
	f, e := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	if _, e := f.Write(raw); e != nil {
		return e
	}
	if e := f.Sync(); e != nil {
		return e
	}
	return f.Close()
}

func (g *Gateway) installComposePairLocked(c *composePairManager, d *composePairDraft) error {
	id := NewID()
	if err := c.root.Mkdir(id, 0700); err != nil {
		return fail("storage_failed")
	}
	// A partial installation is retained as a fence. Never auto-replace
	// potentially durable enrollment data or its order history.
	c.unknown = true
	root, err := c.root.OpenRoot(id)
	if err != nil {
		return fail("outcome_unknown")
	}
	defer root.Close()
	cfg, _ := json.Marshal(d.disk)
	files := []struct {
		name string
		raw  []byte
	}{{"enrollment.json", cfg}, {"leaf.json", d.leaf}}
	if d.disk.Network != "" {
		files = append(files, struct {
			name string
			raw  []byte
		}{"issuer.json", d.profile}, struct {
			name string
			raw  []byte
		}{"renewal.json", d.plan})
	}
	for _, file := range files {
		if writeComposePairFile(root, file.name, file.raw) != nil {
			return fail("outcome_unknown")
		}
	}
	selection, _ := json.Marshal(id)
	if syncOwnedDNSDir(root) != nil || syncOwnedDNSDir(c.root) != nil ||
		writeComposePairFile(c.root, composePairIndex, selection) != nil || syncOwnedDNSDir(c.root) != nil ||
		g.loadComposePairLocked(c, id) != nil {
		return fail("outcome_unknown")
	}
	c.selected = id
	c.unknown = false
	return nil
}

func (g *Gateway) loadComposePairLocked(c *composePairManager, id string) (err error) {
	bad := fail("frontend_acme_admission_denied")
	if g.nativeSharedTLS != nil || !frontendHex(id, 24) {
		return bad
	}
	dir := filepath.Join(c.dir, id)
	path := filepath.Join(dir, "enrollment.json")
	raw, err := readLocalPrivateInput(path, 2048)
	defer clear(raw)
	var d composePairDisk
	k := []string{"epoch", "listen", "apex", "child", "issuerSubnet", "managementSubnet", "approvedRules"}
	if err != nil || strictObject(raw, map[string]bool{"epoch": true, "listen": true, "apex": true, "child": true, "issuerSubnet": true, "managementSubnet": true, "approvedRules": true}, &d) != nil ||
		d.Epoch != c.epoch || d.Management != g.managementNetwork.String() {
		return bad
	}
	if _, err := wolExactObject(raw, k, k); err != nil {
		return bad
	}
	if d.Network == "" {
		return g.loadComposePairReceiverLocked(c, d, dir, path, raw)
	}
	network, err := netip.ParsePrefix(d.Network)
	if err != nil || network.String() != d.Network {
		return bad
	}
	r, _, rules, hash, err := g.composePairApprovalLocked(d)
	if err != nil || d.Grant != hash {
		return bad
	}
	ctx, cancel := context.WithCancel(c.ctx)
	n := &nativeSharedTLS{ctx: ctx, cancel: cancel, listen: d.Listen, path: path, digest: sha256.Sum256(raw),
		pairApex: d.Apex, pairChild: d.Child, rules: rules, certs: map[string]bool{r.Certificate: true}, revision: r.Revision,
		privateIssuer: &privateDNS01RenewalScope{network, g.managementNetwork}, sites: map[string]*nativeSharedSite{}}
	defer func() {
		if err != nil {
			n.close()
		}
	}()
	n.sites[d.Apex] = &nativeSharedSite{config: nativeSharedACMESite{Host: d.Apex, Leaf: r.LeafSHA256, TLSInput: filepath.Join(dir, "leaf.json"), DNS01: filepath.Join(dir, "renewal.json")}}
	n.sites[d.Child] = &nativeSharedSite{config: nativeSharedACMESite{Host: d.Child, Leaf: r.LeafSHA256, Share: d.Apex}}
	_, port, _ := net.SplitHostPort(d.Listen)
	targets := map[string]bool{}
	for _, spec := range g.state.Services {
		if spec.Listen == d.Listen {
			targets[spec.Target] = true
		}
	}
	load, done := context.WithTimeout(ctx, 5*time.Second)
	defer done()
	if err := n.loadPair(load, n.sites[d.Apex].config, port, targets, net.JoinHostPort("127.0.0.1", strconv.Itoa(g.managementPort))); err != nil {
		return err
	}
	n.initPairControl()
	g.restoreComposePairGrantExtensionLocked(n)
	g.nativeSharedTLS = n
	if err := g.applyFrontendTLSLocked(r); err != nil {
		g.nativeSharedTLS = nil
		return err
	}
	g.loadComposePairMappingLocked(n)
	g.configureManagedTLSSenderLocked(filepath.Dir(c.dir))
	if selected := g.state.FrontendPairRenewal; selected != nil && selected.Binding == n.control.binding && selected.Enabled {
		n.updatePairWorkerLocked()
	}
	return nil
}

// A passive paired site retains its own reviewed instance of the site key.
// No issuer profile, DNS secret, or issuer account is loaded on the receiver.
func (g *Gateway) composePairReceiverMaterial(d composePairDisk, r frontendTLSPolicy, cert Spec, raw []byte, initial bool) (*ManagementTLS, error) {
	bad := fail("frontend_acme_material_invalid")
	approved, err := parsePublicCertificates([]byte(cert.CertificatePEM))
	if err != nil || len(approved) < 2 {
		return nil, bad
	}
	_, port, _ := net.SplitHostPort(d.Listen)
	origin := "https://" + net.JoinHostPort(d.Apex, port)
	m, err := initializeManagementTLS(raw, origin, "private-preview", g.now())
	if err != nil {
		return nil, bad
	}
	_, key, chain, err := managementTLSMaterial(raw, d.Apex)
	clear(key)
	roots := x509.NewCertPool()
	anchor := approved[len(approved)-1]
	roots.AddCert(anchor)
	if err != nil || len(chain) < 2 || certificateHash(chain[len(chain)-1].Raw) != certificateHash(anchor.Raw) ||
		certificateHash(chain[0].RawSubjectPublicKeyInfo) != r.SPKI ||
		initial && hex.EncodeToString(m.leaf[:]) != r.LeafSHA256 ||
		!verifyPairedWebsiteLeaf(raw, m.leaf, roots, d.Apex, d.Child) {
		m.Close()
		return nil, bad
	}
	return m, nil
}

func (g *Gateway) loadComposePairReceiverLocked(c *composePairManager, d composePairDisk, dir, path string, enrollment []byte) (err error) {
	r, cert, rules, hash, err := g.composePairApprovalLocked(d)
	if err != nil || d.Grant != hash {
		return fail("frontend_acme_admission_denied")
	}
	material := filepath.Join(dir, "leaf.json")
	raw, err := readLocalPrivateInput(material, 96<<10)
	defer clear(raw)
	if err != nil {
		return fail("frontend_acme_material_invalid")
	}
	m, err := g.composePairReceiverMaterial(d, r, cert, raw, false)
	if err != nil {
		return err
	}
	m.source = material
	ctx, cancel := context.WithCancel(c.ctx)
	n := &nativeSharedTLS{ctx: ctx, cancel: cancel, listen: d.Listen, path: path, digest: sha256.Sum256(enrollment), pairApex: d.Apex, pairChild: d.Child,
		revision: r.Revision, rules: rules, certs: map[string]bool{r.Certificate: true}, sites: map[string]*nativeSharedSite{
			d.Apex:  {config: nativeSharedACMESite{Host: d.Apex, TLSInput: material, Leaf: r.LeafSHA256}, tls: m},
			d.Child: {config: nativeSharedACMESite{Host: d.Child, Share: d.Apex}, tls: m},
		}}
	n.pairTLS = pairedWebsiteTLSConfig(m, d.Apex, d.Child)
	g.nativeSharedTLS = n
	if err := g.applyFrontendTLSLocked(r); err != nil {
		g.nativeSharedTLS = nil
		n.close()
		return err
	}
	g.configureComposeFrontendReceiverLocked(filepath.Dir(c.dir), m, n)
	return nil
}
