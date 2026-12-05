package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const acmeNativeReceiptName = "native-prepared.json"

type acmeNativeConfig struct {
	Version               int              `json:"version"`
	Vault                 string           `json:"vault"`
	Master                string           `json:"master"`
	Installation          string           `json:"installation"`
	Issuer                string           `json:"issuer"`
	Account               string           `json:"account"`
	SourceService         string           `json:"sourceService"`
	IdentityEpoch         string           `json:"identityEpoch"`
	Binding               ACMEVaultBinding `json:"binding"`
	DirectoryURL          string           `json:"directoryURL"`
	Address               string           `json:"address"`
	TermsURL              string           `json:"termsURL"`
	TransportCertificates [][]byte         `json:"transportCertificates"`
	IssuerCertificates    [][]byte         `json:"issuerCertificates"`
}
type ACMENativePreparePlan struct{ ID, ConfigHash, Installation string }
type ACMENativePrepareResult struct{ State, ConfigHash, Installation string }
type acmeNativeReceipt struct {
	Version    int
	ConfigHash string
	Input      acmeInstallationInput
}
type ACMENativePrepared struct {
	vault *ACMEVault
	input acmeInstallationInput
}

func (h *ACMENativePrepared) Close() {
	if h != nil && h.vault != nil {
		h.vault.Close()
	}
}

// This handle is uninstalled native material. No signing, enrollment or management authority is exposed.
func (*ACMENativePrepared) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[uninstalled native ACME material]")
}
func (*ACMENativePrepared) MarshalJSON() ([]byte, error) {
	return []byte(`"[uninstalled native ACME material]"`), nil
}

type acmeNativeCustody struct {
	directory, master os.FileInfo
	masterHash        [32]byte
}

func (s *acmeNativeCustody) matches(v *ACMEVault) bool {
	return s != nil && os.SameFile(s.directory, v.dirInfo) && os.SameFile(s.master, v.masterInfo) && s.masterHash == v.masterHash
}
func readACMENativeConfig(path string) (acmeNativeConfig, []byte, os.FileInfo, error) {
	var c acmeNativeConfig
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return c, nil, nil, fail("acme_native_input")
	}
	before, e := os.Lstat(path)
	if e != nil {
		return c, nil, nil, e
	}
	raw, e := readLocalPrivateInput(path, 128<<10)
	if e != nil {
		return c, nil, nil, e
	}
	var obj map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&obj) != nil || len(obj) != 14 {
		return c, nil, nil, fail("acme_native_input")
	}
	canonical, _ := json.Marshal(obj)
	if !bytes.Equal(raw, canonical) {
		return c, nil, nil, fail("acme_native_input")
	}
	for _, v := range obj {
		if v == nil {
			return c, nil, nil, fail("acme_native_input")
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil {
		return c, nil, nil, fail("acme_native_input")
	}
	after, e := os.Lstat(path)
	if e != nil || !os.SameFile(before, after) {
		return c, nil, nil, fail("acme_native_input")
	}
	n := c.native()
	_, a := acmeTrustManifest(n.TransportCertificates)
	_, b := acmeTrustManifest(n.IssuerCertificates)
	if c.Version != 1 || !filepath.IsAbs(c.Vault) || filepath.Clean(c.Vault) != c.Vault || !filepath.IsAbs(c.Master) || filepath.Clean(c.Master) != c.Master || !namePattern.MatchString(n.ID) || !namePattern.MatchString(n.IssuerID) || !namePattern.MatchString(n.AccountID) || !namePattern.MatchString(n.SourceService) || !validWOLHex(n.IdentityEpoch, 64) || !validWOLHex(n.Binding.Owner, 64) || n.Binding.Epoch == 0 || !acmeNativeURLs(n) || !a || !b {
		return c, nil, nil, fail("acme_native_input")
	}
	return c, raw, before, nil
}
func (c acmeNativeConfig) native() acmeInstallationInput {
	return acmeInstallationInput{Version: 1, ID: c.Installation, IssuerID: c.Issuer, AccountID: c.Account, SourceService: c.SourceService, IdentityEpoch: c.IdentityEpoch, Binding: c.Binding, DirectoryURL: c.DirectoryURL, Address: c.Address, TermsURL: c.TermsURL, TransportCertificates: c.TransportCertificates, IssuerCertificates: c.IssuerCertificates}
}
func nativeCustody(c acmeNativeConfig) (*acmeNativeCustody, error) {
	root, e := openLocalPrivateInputRoot(c.Vault)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	dir, e := root.Open(".")
	if e != nil {
		return nil, e
	}
	defer dir.Close()
	info, e := dir.Stat()
	if e != nil || !localDescriptorACL(dir) {
		return nil, fail("acme_native_custody")
	}
	master, e := os.Lstat(c.Master)
	if e != nil {
		return nil, e
	}
	key, h, e := acmeVaultMaster(c.Master)
	clear(key)
	if e != nil {
		return nil, e
	}
	after, e := os.Lstat(c.Master)
	if e != nil || !os.SameFile(master, after) {
		return nil, fail("acme_native_custody")
	}
	rel, e := filepath.Rel(c.Vault, c.Master)
	if e != nil || rel == "." || !(rel == ".." || len(rel) > 3 && rel[:3] == "../") {
		return nil, fail("acme_vault_master_not_external")
	}
	return &acmeNativeCustody{info, master, h}, nil
}
func PrepareACMEKeyOnly(ctx context.Context, path string, confirm func(ACMENativePreparePlan) bool) (ACMENativePrepareResult, error) {
	var out ACMENativePrepareResult
	if ctx == nil || ctx.Err() != nil {
		return out, fail("acme_cancelled")
	}
	c, raw, info, e := readACMENativeConfig(path)
	if e != nil {
		return out, e
	}
	defer clear(raw)
	snap, e := nativeCustody(c)
	if e != nil {
		return out, e
	}
	root, e := openLocalPrivateInputRoot(c.Vault)
	if e != nil {
		return out, e
	}
	for _, n := range []string{"vault.json", "vault.journal", "recovery.json", "recovery.journal", acmeNativeReceiptName} {
		_, e = root.Lstat(n)
		if !os.IsNotExist(e) {
			root.Close()
			return out, fail("acme_native_exists")
		}
	}
	root.Close()
	plan := ACMENativePreparePlan{NewID(), acmeVaultHash(raw), c.Installation}
	if confirm == nil || !confirm(plan) || ctx.Err() != nil {
		return out, fail("acme_native_cancelled")
	}
	_, again, current, e := readACMENativeConfig(path)
	defer clear(again)
	if e != nil || !os.SameFile(info, current) || !bytes.Equal(raw, again) {
		return out, fail("acme_native_changed")
	}
	v, e := openACMEVaultExpected(c.Vault, c.Master, c.Binding, true, snap)
	if e != nil {
		if e.Error() == "acme_native_changed" {
			return out, e
		}
		return ACMENativePrepareResult{State: "incomplete"}, fail("acme_native_incomplete")
	}
	defer v.Close()
	incomplete := func() (ACMENativePrepareResult, error) {
		return ACMENativePrepareResult{State: "incomplete"}, fail("acme_native_incomplete")
	}
	if ctx.Err() != nil {
		return incomplete()
	}
	n := c.native()
	n.Account, e = v.Stage(c.Binding, "account")
	if e != nil {
		return incomplete()
	}
	if ctx.Err() != nil {
		return incomplete()
	}
	leaf, e := v.Stage(c.Binding, "leaf")
	if e != nil {
		return incomplete()
	}
	n.Leaves = []ACMEVaultRef{leaf}
	if _, e = v.DescribeRefs(ctx, c.Binding, c.Installation, n.Account, n.Leaves); e != nil {
		return incomplete()
	}
	receipt, _ := json.Marshal(acmeNativeReceipt{1, plan.ConfigHash, n})
	if ctx.Err() != nil {
		return incomplete()
	}
	if e = writeACMENativeReceipt(v, receipt); e != nil {
		return incomplete()
	}
	return ACMENativePrepareResult{"key-only", plan.ConfigHash, c.Installation}, nil
}
func writeACMENativeReceipt(v *ACMEVault, raw []byte) error {
	if len(raw) > 128<<10 {
		return fail("acme_native_receipt")
	}
	if e := v.checkStore(); e != nil {
		return e
	}
	f, e := v.root.OpenFile(acmeNativeReceiptName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !localPrivateFile(f, info) {
		return fail("acme_native_receipt")
	}
	if _, e = f.Write(raw); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = v.directory.Sync(); e != nil {
		return e
	}
	after, e := v.root.Lstat(acmeNativeReceiptName)
	if e != nil || !os.SameFile(info, after) {
		return fail("acme_native_receipt")
	}
	got, e := localRead(v.root, acmeNativeReceiptName, 128<<10)
	defer clear(got)
	if e != nil || !bytes.Equal(raw, got) {
		return fail("acme_native_receipt")
	}
	final, err := v.root.Lstat(acmeNativeReceiptName)
	if err != nil || !os.SameFile(info, final) {
		return fail("acme_native_receipt")
	}
	return v.checkStore()
}
func OpenACMENativePrepared(ctx context.Context, path string) (*ACMENativePrepared, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, fail("acme_cancelled")
	}
	c, raw, inputInfo, e := readACMENativeConfig(path)
	if e != nil {
		return nil, e
	}
	defer clear(raw)
	v, e := OpenACMEVault(c.Vault, c.Master, c.Binding)
	if e != nil {
		return nil, e
	}
	bad := func() (*ACMENativePrepared, error) { v.Close(); return nil, fail("acme_native_prepared_invalid") }
	if v.header.RecoveryInstallation != "" || v.recoveryActive {
		return bad()
	}
	data, e := localRead(v.root, acmeNativeReceiptName, 128<<10)
	if e != nil {
		return bad()
	}
	defer clear(data)
	var r acmeNativeReceipt
	if !acmeVaultCanonical(data, &r) || r.Version != 1 || r.ConfigHash != acmeVaultHash(raw) {
		return bad()
	}
	expected := c.native()
	expected.Account = r.Input.Account
	expected.Leaves = r.Input.Leaves
	if acmeManagementHash(expected) != acmeManagementHash(r.Input) || len(r.Input.Leaves) != 1 {
		return bad()
	}
	if _, e = v.DescribeRefs(ctx, c.Binding, c.Installation, r.Input.Account, r.Input.Leaves); e != nil {
		return bad()
	}
	_, finalRaw, finalInfo, err := readACMENativeConfig(path)
	defer clear(finalRaw)
	if err != nil || !os.SameFile(inputInfo, finalInfo) || !bytes.Equal(raw, finalRaw) {
		return bad()
	}
	return &ACMENativePrepared{v, r.Input}, nil
}
