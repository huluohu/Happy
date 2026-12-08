package core

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"
	"unicode/utf8"

	"happy.local/happy/internal/acmeissuer"
	"happy.local/happy/internal/jsonbound"
)

const ownedDNS01JournalName = "dns01-operation.jsonl"
const ownedDNS01ChainName = "dns01-chain.pem"
const ownedDNS01ProfileLimit = 128 << 10

type ownedDNS01Profile struct {
	Version          int    `json:"version"`
	Name             string `json:"name"`
	Alias            string `json:"alias"`
	Zone             string `json:"zone"`
	DNSAddress       string `json:"address"`
	TSIGName         string `json:"tsigName"`
	TSIGSecret       string `json:"tsigSecret"`
	Directory        string `json:"directory"`
	CAAddress        string `json:"caAddress"`
	TransportRootPEM string `json:"transportRootPEM"`
	IssuerRootPEM    string `json:"issuerRootPEM"`
	AccountKeyPEM    string `json:"accountKeyPEM"`
	LeafKeyPEM       string `json:"leafKeyPEM"`
}

type OwnedDNS01Candidate struct {
	State         string `json:"state"`
	Certificate   string `json:"certificate"`
	Fingerprint   string `json:"fingerprint"`
	AccountURL    string `json:"accountURL"`
	ProfileSHA256 string `json:"profileSHA256"`
}

func decodeOwnedDNS01(raw []byte) (ownedDNS01Profile, error) {
	var p ownedDNS01Profile
	if !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return p, fail("dns01_profile_invalid")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return p, fail("dns01_profile_invalid")
	}
	keys := map[string]bool{"version": true, "name": true, "alias": true, "zone": true, "address": true, "tsigName": true,
		"tsigSecret": true, "directory": true, "caAddress": true, "transportRootPEM": true, "issuerRootPEM": true,
		"accountKeyPEM": true, "leafKeyPEM": true}
	for d.More() {
		k, e := d.Token()
		key, ok := k.(string)
		if e != nil || !ok || !keys[key] {
			return p, fail("dns01_profile_invalid")
		}
		delete(keys, key)
		if key == "version" {
			var v int
			if d.Decode(&v) != nil || v != 1 && v != 2 {
				return p, fail("dns01_profile_invalid")
			}
		} else {
			var v string
			if d.Decode(&v) != nil || v == "" {
				return p, fail("dns01_profile_invalid")
			}
		}
	}
	t, e = d.Token()
	if e != nil || t != json.Delim('}') || len(keys) != 0 || d.Decode(new(any)) != io.EOF ||
		json.Unmarshal(raw, &p) != nil {
		return ownedDNS01Profile{}, fail("dns01_profile_invalid")
	}
	return p, nil
}

func dns01Roots(text string, issuer bool) (*x509.CertPool, error) {
	roots := x509.NewCertPool()
	raw := bytes.TrimSpace([]byte(text))
	count := 0
	for len(raw) > 0 {
		if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) || count >= 4 {
			return nil, fail("dns01_roots_invalid")
		}
		p, b := pem.Decode(raw)
		if p == nil || p.Type != "CERTIFICATE" || len(p.Headers) > 0 {
			return nil, fail("dns01_roots_invalid")
		}
		c, e := x509.ParseCertificate(p.Bytes)
		if e != nil || issuer && !c.IsCA {
			return nil, fail("dns01_roots_invalid")
		}
		roots.AddCert(c)
		raw = bytes.TrimSpace(b)
		count++
	}
	if count == 0 {
		return nil, fail("dns01_roots_invalid")
	}
	return roots, nil
}

func dns01Key(text string) (crypto.Signer, error) {
	raw := bytes.TrimSpace([]byte(text))
	defer clear(raw)
	block, extra := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 ||
		len(bytes.TrimSpace(extra)) != 0 {
		return nil, fail("dns01_key_invalid")
	}
	defer clear(block.Bytes)
	canonical := pem.EncodeToMemory(block)
	defer clear(canonical)
	if !bytes.Equal(bytes.TrimSpace(canonical), raw) {
		return nil, fail("dns01_key_invalid")
	}
	v, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	k, ok := v.(*ecdsa.PrivateKey)
	if e != nil || !ok || k.Curve.Params().BitSize != 256 {
		return nil, fail("dns01_key_invalid")
	}
	return k, nil
}

func (p ownedDNS01Profile) issuerProfile() acmeissuer.OwnedDNS01Profile {
	return acmeissuer.OwnedDNS01Profile{Name: p.Name, Pair: p.Version == 2, Alias: p.Alias, Zone: p.Zone,
		Address: p.DNSAddress, TSIGName: p.TSIGName, TSIGSecret: p.TSIGSecret}
}

func ownedDNS01IssuerOptions(p ownedDNS01Profile) (acmeissuer.Options, crypto.Signer, error) {
	cap, err := acmeissuer.NewOwnedDNS01(p.issuerProfile())
	if err != nil {
		return acmeissuer.Options{}, nil, fail("dns01_profile_invalid")
	}
	return ownedDNS01Options(p, cap)
}

func ownedDNS01Options(p ownedDNS01Profile, cap *acmeissuer.OwnedDNS01) (acmeissuer.Options, crypto.Signer, error) {
	tr, te := dns01Roots(p.TransportRootPEM, false)
	ir, ie := dns01Roots(p.IssuerRootPEM, true)
	account, ae := dns01Key(p.AccountKeyPEM)
	leaf, le := dns01Key(p.LeafKeyPEM)
	if cap == nil || te != nil || ie != nil || ae != nil || le != nil {
		return acmeissuer.Options{}, nil, fail("dns01_profile_invalid")
	}
	return acmeissuer.Options{DNS01: cap, AccountKey: account, DirectoryURL: p.Directory, Address: p.CAAddress,
		TransportRoots: tr, IssuerRoots: ir, Timeout: 25 * time.Second, MaxRequests: 32}, leaf, nil
}

type ownedDNS01Approval struct {
	root                               *os.Root
	file                               string
	inode                              os.FileInfo
	digest                             [32]byte
	id, capability, directory, address string
	names                              []string
	journal                            *ownedDNS01Journal
}

func (a ownedDNS01Approval) Check(ctx context.Context, intent acmeissuer.Intent) error {
	if ctx.Err() != nil || intent.Purpose != "issue" || intent.ID != a.id || intent.Binding != (acmeissuer.Binding{Owner: "local-owner", Session: a.id, Revision: 1}) ||
		!slices.Equal(intent.Names, a.names) || intent.DNS01Binding != a.capability ||
		intent.DirectoryURL != a.directory || intent.Address != a.address || intent.PreviousFingerprint != "" || intent.TermsURL != "" || (intent.DNS01AccountURL != "" || intent.DNS01PreviousOrderURL != "") {
		return acmeissuer.ErrDenied
	}
	return a.unchanged(ctx)
}

func (a ownedDNS01Approval) unchanged(ctx context.Context) error {
	if ctx.Err() != nil || a.journal != nil && a.journal.valid() != nil {
		return acmeissuer.ErrDenied
	}
	now, e := a.root.Lstat(a.file)
	if e != nil || !os.SameFile(a.inode, now) {
		return acmeissuer.ErrDenied
	}
	raw, e := localRead(a.root, a.file, ownedDNS01ProfileLimit)
	defer clear(raw)
	after, err := a.root.Lstat(a.file)
	if e != nil || err != nil || !os.SameFile(a.inode, after) || sha256.Sum256(raw) != a.digest || ctx.Err() != nil {
		return acmeissuer.ErrDenied
	}
	return nil
}

type ownedDNS01Journal struct {
	f        *os.File
	name     string
	root     *os.Root
	inode    os.FileInfo
	expected []byte
	records  []acmeissuer.Record
}

func (j *ownedDNS01Journal) valid() error {
	name := j.name
	if name == "" {
		name = ownedDNS01JournalName
	}
	now, e := j.root.Lstat(name)
	if e != nil || !os.SameFile(j.inode, now) {
		return fail("dns01_journal_changed")
	}
	b, e := localRead(j.root, name, 128<<10)
	after, a := j.root.Lstat(name)
	if e != nil || a != nil || !os.SameFile(j.inode, after) || !bytes.Equal(b, j.expected) {
		return fail("dns01_journal_changed")
	}
	return nil
}

func (j *ownedDNS01Journal) Load(ctx context.Context) ([]acmeissuer.Record, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return append([]acmeissuer.Record(nil), j.records...), j.valid()
}

func (j *ownedDNS01Journal) Save(ctx context.Context, r acmeissuer.Record) error {
	if ctx.Err() != nil || j.f == nil || len(j.records) >= 12 || j.valid() != nil {
		return fail("dns01_journal_refused")
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > 96<<10 || len(j.expected)+len(raw)+1 > 128<<10 {
		return fail("dns01_journal_refused")
	}
	raw = append(raw, '\n')
	n, e := j.f.Write(raw)
	if e != nil || n != len(raw) || j.f.Sync() != nil {
		return fail("dns01_journal_unconfirmed")
	}
	j.expected = append(j.expected, raw...)
	j.records = append(j.records, r)
	return j.valid()
}

func syncOwnedDNSDir(root *os.Root) error {
	d, e := root.Open(".")
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}

// RunOwnedDNS01 uses a fresh owner-private directory for one explicit attempt.
// No codepath automatically retries an uncertain attempt or modifies a live
// certificate. The returned public chain is a candidate for explicit use.
func RunOwnedDNS01(ctx context.Context, path string) (OwnedDNS01Candidate, error) {
	var result OwnedDNS01Candidate
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return result, fail("dns01_profile_invalid")
	}
	name := filepath.Base(path)
	if name == ownedDNS01JournalName || name == ownedDNS01ChainName {
		return result, fail("dns01_profile_invalid")
	}
	root, e := openLocalPrivateInputRoot(filepath.Dir(path))
	if e != nil {
		return result, fail("dns01_profile_unavailable")
	}
	defer root.Close()
	inode, e := root.Lstat(name)
	if e != nil {
		return result, fail("dns01_profile_unavailable")
	}
	raw, e := localRead(root, name, ownedDNS01ProfileLimit)
	if e != nil || len(raw) == 0 {
		return result, fail("dns01_profile_unavailable")
	}
	defer clear(raw)
	p, e := decodeOwnedDNS01(raw)
	if e != nil {
		return result, e
	}
	options, leaf, e := ownedDNS01IssuerOptions(p)
	if e != nil {
		return result, e
	}
	id := NewID()
	authority := ownedDNS01Approval{root: root, file: name, inode: inode, digest: sha256.Sum256(raw), id: id,
		names: options.DNS01.Names(), capability: options.DNS01.Binding(), directory: p.Directory, address: p.CAAddress}
	if a := authority.unchanged(ctx); a != nil {
		return result, fail("dns01_profile_changed")
	}
	if _, e := root.Lstat(ownedDNS01ChainName); !errors.Is(e, os.ErrNotExist) {
		return result, fail("dns01_output_exists")
	}
	f, e := root.OpenFile(ownedDNS01JournalName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return result, fail("dns01_attempt_exists")
	}
	defer f.Close()
	if f.Sync() != nil || syncOwnedDNSDir(root) != nil {
		return result, fail("dns01_journal_unconfirmed")
	}
	journalInode, je := f.Stat()
	if je != nil {
		return result, fail("dns01_journal_unconfirmed")
	}
	j := &ownedDNS01Journal{f: f, root: root, inode: journalInode}
	authority.journal = j
	options.Authority, options.Journal, options.Broker = authority, j, acmeissuer.NewBroker()
	issuer, e := acmeissuer.New(options)
	if e != nil {
		return result, fail("dns01_profile_refused")
	}
	defer issuer.Close()
	issued, e := issuer.Issue(ctx, acmeissuer.Request{ID: id, Binding: acmeissuer.Binding{Owner: "local-owner", Session: id, Revision: 1}, Names: options.DNS01.Names(), LeafKey: leaf})
	if e != nil {
		if errors.Is(e, acmeissuer.ErrUnknown) {
			return result, fail("dns01_outcome_unknown")
		}
		return result, fail("dns01_issuance_refused")
	}
	accountURL := issuer.OwnedDNS01AccountURL()
	if accountURL == "" {
		return result, fail("dns01_candidate_unconfirmed")
	}
	var pemOut bytes.Buffer
	for _, cert := range issued.Chain {
		if pem.Encode(&pemOut, &pem.Block{Type: "CERTIFICATE", Bytes: cert}) != nil || pemOut.Len() > 96<<10 {
			return result, fail("dns01_candidate_unconfirmed")
		}
	}
	if authority.unchanged(ctx) != nil {
		return result, fail("dns01_candidate_unconfirmed")
	}
	temp := ".dns01-" + id + ".tmp"
	out, e := root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return result, fail("dns01_candidate_unconfirmed")
	}
	defer root.Remove(temp)
	n, e := out.Write(pemOut.Bytes())
	se := out.Sync()
	ce := out.Close()
	if e != nil || n != pemOut.Len() || se != nil || ce != nil || authority.unchanged(ctx) != nil ||
		root.Link(temp, ownedDNS01ChainName) != nil || root.Remove(temp) != nil || syncOwnedDNSDir(root) != nil {
		return result, fail("dns01_candidate_unconfirmed")
	}
	return OwnedDNS01Candidate{State: "issued_not_installed", Certificate: ownedDNS01ChainName, Fingerprint: issued.Fingerprint, AccountURL: accountURL, ProfileSHA256: fmt.Sprintf("%x", authority.digest)}, nil
}
