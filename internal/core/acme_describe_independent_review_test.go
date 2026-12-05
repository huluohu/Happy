package core

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
)

type independentDescribeContext struct {
	context.Context
	calls         int
	afterSnapshot func()
}

func (c *independentDescribeContext) Err() error {
	c.calls++
	if c.calls == 2 {
		c.afterSnapshot()
	}
	return c.Context.Err()
}

func TestIndependentDescribeSnapshotAndTemporaryScalarCannotChangeLegacyKey(t *testing.T) {
	v, b, a, l := describeFixture(t)
	signer, e := v.Lease(b, a)
	if e != nil {
		t.Fatal(e)
	}
	before := append([]byte(nil), v.raw...)
	leaves := []ACMEVaultRef{l}
	ctx := &independentDescribeContext{Context: context.Background(), afterSnapshot: func() { leaves[0].ID = "caller-changed-after-entry"; leaves[0].SPKI = "" }}
	description, e := v.DescribeRefs(ctx, b, "installation-1", a, leaves)
	if e != nil || len(description.Leaves) != 1 || description.Leaves[0].Ref != l {
		t.Fatal("caller slice changed already captured reference tuple", e)
	}
	public, e := x509.ParsePKIXPublicKey(description.Account.PublicDER)
	if e != nil {
		t.Fatal(e)
	}
	digest := sha256.Sum256([]byte("independent legacy signature after metadata/decrypt scalar clearing"))
	signature, e := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if e != nil || !ecdsa.VerifyASN1(public.(*ecdsa.PublicKey), digest[:], signature) {
		t.Fatal("temporary scalar clearing damaged stored or already leased legacy key", e)
	}
	if !bytes.Equal(before, v.raw) {
		t.Fatal("metadata/signature check rewrote key object")
	}
	description.Account.PublicDER[0] ^= 1
	description.Leaves[0].PublicDER[0] ^= 1
	description.Leaves[0].Ref.ID = "mutated output"
	fresh, e := v.DescribeRefs(context.Background(), b, "installation-1", a, []ACMEVaultRef{l})
	if e != nil || fresh.Leaves[0].Ref != l || fresh.Account.PublicDER[0] != 0x30 || fresh.Leaves[0].PublicDER[0] != 0x30 {
		t.Fatal("returned DER/reference aliases vault or another result", e)
	}
	if _, e = v.Stage(b, "leaf"); e != nil {
		t.Fatal("legacy Stage was accidentally damaged by metadata-only API", e)
	}
}

func TestIndependentDescribeSameBytesJournalAndHistoryInodesArePartOfACK(t *testing.T) {
	for _, name := range []string{"vault.journal", "recovery.json", "recovery.journal"} {
		t.Run(name, func(t *testing.T) {
			v, b, a, l := describeFixture(t)
			if _, e := v.EnableRecoveryStore(b, "installation-1"); e != nil {
				t.Fatal(e)
			}
			v.fault = func(at string) error {
				if at != "describe.after-read" {
					return nil
				}
				file := filepath.Join(v.path, name)
				raw, e := os.ReadFile(file)
				if e != nil {
					return e
				}
				replacement := file + ".owned-independent"
				if e = os.WriteFile(replacement, raw, 0600); e != nil {
					return e
				}
				return os.Rename(replacement, file)
			}
			d, e := v.DescribeRefs(context.Background(), b, "installation-1", a, []ACMEVaultRef{l})
			if e == nil || d.VaultID != "" || len(d.Account.PublicDER) != 0 || len(d.Leaves) != 0 || !v.fenced {
				t.Fatal("same-byte journal/history replacement published descriptor", e)
			}
		})
	}
}

func TestIndependentDescribeRejectedCallerBindingCannotUnlockOrPoisonHealthyMetadata(t *testing.T) {
	v, b, a, l := describeFixture(t)
	if _, e := v.EnableRecoveryStore(b, "installation-1"); e != nil {
		t.Fatal(e)
	}
	revision, active, seals := v.header.Revision, v.recoveryActive, v.recoverySeals
	bad := a
	bad.Revision++
	for _, tc := range []struct {
		id      string
		account ACMEVaultRef
	}{{"different-installation", a}, {"installation-1", bad}} {
		d, e := v.DescribeRefs(context.Background(), b, tc.id, tc.account, []ACMEVaultRef{l})
		if e == nil || d.VaultID != "" {
			t.Fatal("inexact caller input yielded metadata")
		}
		if v.fenced || v.recoveryActive != active || v.header.Revision != revision || v.recoverySeals != seals {
			t.Fatal("invalid caller metadata request changed native store authority")
		}
	}
	d, e := v.DescribeRefs(context.Background(), b, "installation-1", a, []ACMEVaultRef{l})
	if e != nil || d.LockState != "enrolled" {
		t.Fatal("healthy enrolled metadata became unavailable", e)
	}
	if _, e = v.Lease(b, a); e == nil {
		t.Fatal("metadata reopened generic signer")
	}
}
