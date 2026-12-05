package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"fmt"
	"io"
	"os"
)

// ACMEVaultPublicRef is native-only public metadata, never a signing handle.
type ACMEVaultPublicRef struct {
	Ref       ACMEVaultRef
	PublicDER []byte
}

func (ACMEVaultPublicRef) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private ACME public reference]")
}
func (ACMEVaultPublicRef) MarshalJSON() ([]byte, error) {
	return []byte(`"[private ACME public reference]"`), nil
}

// ACMEVaultDescription is a finite authenticated read snapshot, not permission
// to execute, sign, mutate or recover a journal. Its byte slices are detached.
type ACMEVaultDescription struct {
	VaultID              string
	NativeBinding        ACMEVaultBinding
	KeySnapshotRevision  uint64
	RecoveryInstallation string
	LockState            string
	Account              ACMEVaultPublicRef
	Leaves               []ACMEVaultPublicRef
}

func (ACMEVaultDescription) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private ACME vault description]")
}
func (ACMEVaultDescription) MarshalJSON() ([]byte, error) {
	return []byte(`"[private ACME vault description]"`), nil
}

// describeIdentities is only used while holding mu and a lifecycle lease.
// These fixed identities supplement checkStore's private FD/ACL/content checks,
// detecting same-bytes replacement between the first read and acknowledgement.
func (v *ACMEVault) describeIdentities() (map[string]os.FileInfo, error) {
	names := []string{"vault.json", "vault.journal"}
	if v.header.RecoveryInstallation != "" {
		names = append(names, "recovery.json", "recovery.journal")
	}
	out := make(map[string]os.FileInfo, len(names)+1)
	for _, n := range names {
		s, e := v.root.Lstat(n)
		if e != nil {
			return nil, e
		}
		out[n] = s
	}
	s, e := os.Lstat(v.masterPath)
	if e != nil {
		return nil, e
	}
	out["master"] = s
	for _, info := range out {
		uid, ok := localOwner(info)
		if !ok || uid != uint64(os.Geteuid()) || info.Mode() != 0600 || !singleLink(info) {
			return nil, fail("acme_vault_custody")
		}
	}
	return out, nil
}

// DescribeRefs never calls Lease or exports a private key. It intentionally
// works for valid restart_locked vaults without changing their signing/write gate.
func (v *ACMEVault) DescribeRefs(ctx context.Context, b ACMEVaultBinding, installation string, account ACMEVaultRef, leaves []ACMEVaultRef) (ACMEVaultDescription, error) {
	var empty ACMEVaultDescription
	if v == nil || v.acmeVaultData == nil || ctx == nil || ctx.Err() != nil || !acmeRecoveryToken(installation) || len(leaves) < 1 || len(leaves) > 8 || b != v.binding || account.Purpose != "account" {
		return empty, fail("acme_description_input")
	}
	refs := make([]ACMEVaultRef, 1, len(leaves)+1)
	refs[0] = account
	refs = append(refs, leaves...)
	seen := map[string]bool{}
	for i, r := range refs {
		if len(r.ID) == 0 || len(r.ID) > 128 || len(r.VaultID) > 128 || r.Revision == 0 || !validWOLHex(r.SPKI, 64) || seen[r.ID] || i > 0 && r.Purpose != "leaf" {
			return empty, fail("acme_description_input")
		}
		seen[r.ID] = true
	}
	if e := v.begin(); e != nil {
		return empty, e
	}
	defer v.wg.Done()
	v.mu.Lock()
	defer v.mu.Unlock()
	if ctx.Err() != nil {
		return empty, ctx.Err()
	}
	if v.header.RecoveryInstallation != "" && v.header.RecoveryInstallation != installation {
		return empty, fail("acme_description_binding")
	}
	before, e := v.describeIdentities()
	if e != nil {
		v.fence()
		return empty, e
	}
	if e = v.checkStore(); e != nil {
		v.fence()
		return empty, e
	}
	p, e := v.decrypt()
	defer clearACMEPayload(&p)
	if e != nil {
		v.fence()
		return empty, e
	}
	out := ACMEVaultDescription{VaultID: v.header.ID, NativeBinding: v.binding, KeySnapshotRevision: v.header.Revision, RecoveryInstallation: v.header.RecoveryInstallation, LockState: "key_only", Leaves: make([]ACMEVaultPublicRef, 0, len(leaves))}
	if v.header.RecoveryInstallation != "" {
		out.LockState = "restart_locked"
		if v.recoveryActive {
			out.LockState = "enrolled"
		}
	}
	for i, r := range refs {
		found := false
		for _, item := range p.Items {
			if item.Ref != r {
				continue
			}
			found = true
			key, e := x509.ParsePKCS8PrivateKey(item.PKCS8)
			if e != nil {
				v.fence()
				return empty, fail("acme_vault_corrupt")
			}
			ec, ok := key.(*ecdsa.PrivateKey)
			if !ok {
				v.fence()
				return empty, fail("acme_vault_corrupt")
			}
			valid := ec.Curve == elliptic.P256() && acmeVaultSPKI(ec.Public()) == r.SPKI
			der, e := x509.MarshalPKIXPublicKey(ec.Public())
			ec.D.SetInt64(0)
			if !valid || e != nil {
				v.fence()
				return empty, fail("acme_vault_corrupt")
			}
			pub := ACMEVaultPublicRef{Ref: r, PublicDER: der}
			if i == 0 {
				out.Account = pub
			} else {
				out.Leaves = append(out.Leaves, pub)
			}
			break
		}
		if !found {
			return empty, fail("acme_vault_reference")
		}
	}
	if e = v.checkpoint("describe.after-read"); e != nil {
		v.fence()
		return empty, e
	}
	if e = v.checkStore(); e != nil {
		v.fence()
		return empty, e
	}
	after, e := v.describeIdentities()
	if e != nil {
		v.fence()
		return empty, e
	}
	for n, info := range before {
		if !os.SameFile(info, after[n]) {
			v.fence()
			return empty, fail("acme_vault_changed")
		}
	}
	v.life.Lock()
	defer v.life.Unlock()
	if v.closed || v.fenced || ctx.Err() != nil {
		return empty, fail("acme_description_closed")
	}
	return out, nil
}
