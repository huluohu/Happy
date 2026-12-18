package core

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/identity"
)

func TestDockerPairRecoveryProjectionKeepsLibraryOwnerAndInvalidatesOldProofs(t *testing.T) {
	b, err := identity.NewBook(identity.Account{Username: "owner", DisplayName: "Owner", Role: "owner"}, userVerifier(t))
	if err != nil {
		t.Fatal(err)
	}
	owner := b.Accounts()[0]
	viewer := identity.Account{Username: "viewer", DisplayName: "Viewer", Role: "viewer"}
	b, err = b.Apply(owner.ID, b.Version(), identity.Change{Operation: "create", Account: viewer, Verifier: userVerifier(t)})
	if err != nil {
		t.Fatal(err)
	}
	registration := func(ownerID string) []byte {
		data, err := json.Marshal(ownedFolderRegistration{FolderBinding: fb.FolderBinding{Store: "fs-" + strings.Repeat("1", 32), Owner: ownerID, Epoch: b.Epoch()}, MediaRoot: "/var/lib/happy-storage"})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	s := diskState{State: State{Schema: 3, Services: []Spec{}, Jobs: []Job{}, Audit: []Audit{},
		Snapshots: []ConfigSnapshot{}, Runtime: map[string]string{}}, Identity: &b, Keys: map[string]string{}}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	marker := []byte(identityMarker)
	original := bytes.Clone(raw)
	if err := CheckDockerPairRecoveryProfile(raw, marker, registration(owner.ID)); err != nil || !bytes.Equal(raw, original) {
		t.Fatal("dry profile did not accept unchanged approved owner/library")
	}
	if err := CheckDockerPairRecoveryProfile(raw, marker, registration(strings.Repeat("2", 64))); err == nil {
		t.Fatal("dry profile accepted registration belonging to a missing owner")
	}
	out, err := ProjectDockerPairRecovery(raw, marker, registration(owner.ID), owner.Username, usersSecret)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := localDecodeState(out)
	if err != nil || decoded.Identity == nil || decoded.Identity.Epoch() != b.Epoch() ||
		decoded.DeviceAuthorizations != nil || decoded.Passkeys != nil || bytes.Contains(out, []byte("deviceAuthorizations")) {
		t.Fatalf("recovered state did not preserve only fresh local authority: %v", err)
	}
	for _, old := range b.Accounts() {
		if _, err := decoded.Identity.Resolve(old.ID, old.AuthVersion); err == nil {
			t.Fatal("prior account proof accepted")
		}
		current, ok, err := decoded.Identity.VerifyPassword(old.Username, usersSecret)
		if err != nil || !ok || current.ID != old.ID || current.AuthVersion != old.AuthVersion+1 {
			t.Fatalf("original password login not preserved: %v", err)
		}
	}
	for _, row := range []struct {
		marker, registration []byte
		name, password       string
	}{
		{nil, registration(owner.ID), owner.Username, usersSecret},
		{marker, registration(strings.Repeat("2", 64)), owner.Username, usersSecret},
		{marker, registration(owner.ID), "viewer", usersSecret},
		{marker, registration(owner.ID), owner.Username, "invalid password"},
	} {
		if out, err := ProjectDockerPairRecovery(raw, row.marker, row.registration, row.name, row.password); err == nil || out != nil {
			t.Fatal("unapproved projection emitted state")
		}
	}
	s.State.Services = []Spec{{Name: "configured", Kind: "tcp", Listen: "127.0.0.1:9440", Target: "127.0.0.1:9441"}}
	raw, err = json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := ProjectDockerPairRecovery(raw, marker, registration(owner.ID), owner.Username, usersSecret); err == nil || out != nil {
		t.Fatal("unreviewed existing service silently dropped")
	}
}

func TestDockerPairRecoveryProjectionRejectsConfiguredOIDC(t *testing.T) {
	g, owner := profileGateway(t)
	_, draft := coreOIDCFixture(t, g)
	approveCoreOIDC(t, g, owner, draft)
	raw, err := json.Marshal(g.state)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := json.Marshal(ownedFolderRegistration{FolderBinding: fb.FolderBinding{
		Store: "fs-" + strings.Repeat("1", 32), Owner: owner.Actor, Epoch: g.state.Identity.Epoch(),
	}, MediaRoot: "/var/lib/happy-storage"})
	if err != nil {
		t.Fatal(err)
	}
	s, err := localDecodeState(raw)
	if err != nil || s.OIDC == nil || !s.OIDC.Providers[0].Enabled {
		t.Fatal("expected a valid saved enabled provider")
	}
	username := s.Identity.Accounts()[0].Username
	if account, ok, err := s.Identity.VerifyPassword(username, oidcOwnerPassword); err != nil || !ok || account.ID != owner.Actor {
		t.Fatal("owner password fixture invalid")
	}
	if err := CheckDockerPairRecoveryProfile(raw, []byte(identityMarker), reg); err == nil {
		t.Fatal("preflight accepted configured OIDC")
	}
	if out, err := ProjectDockerPairRecovery(raw, []byte(identityMarker), reg, username, oidcOwnerPassword); err == nil || out != nil {
		t.Fatal("configured OIDC was silently dropped")
	}
}

func TestDockerPairRecoveryProjectionOmitsRealDeviceGrant(t *testing.T) {
	g, p, review, _, _ := deviceApprovedFixture(t)
	raw, err := json.Marshal(g.state)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := json.Marshal(ownedFolderRegistration{FolderBinding: fb.FolderBinding{Store: "fs-" + strings.Repeat("1", 32),
		Owner: p.Actor, Epoch: g.state.Identity.Epoch()}, MediaRoot: "/var/lib/happy-storage"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := ProjectDockerPairRecovery(raw, []byte(identityMarker), reg, "fixture-owner", "synthetic persistent identity fixture")
	decoded, readErr := localDecodeState(out)
	if err != nil || readErr != nil || decoded.Identity == nil || decoded.Passkeys != nil || decoded.DeviceAuthorizations != nil ||
		bytes.Contains(out, []byte(review.DeviceID)) || bytes.Contains(out, []byte(review.KeyDigest)) {
		t.Fatalf("old fixture device still enrolled or projection refused: %v / %v", err, readErr)
	}
}

func TestDockerPairRecoveryProjectionRequiresNewTLSAuthority(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	makePair := func() (input, leafPEM, rootPEM []byte) {
		rootKey, root, _ := freshWireRoots(t)
		leafKey := freshWireKey(t)
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(991), DNSNames: []string{"localhost"},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, root, &leafKey.PublicKey, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		leafPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		rootPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})
		input, err = json.Marshal(map[string]string{
			"certificatePEM": string(leafPEM), "privateKeyPEM": string(restoreFixturePEM(t, leafKey)),
		})
		if err != nil {
			t.Fatal(err)
		}
		return input, leafPEM, rootPEM
	}
	oldInput, oldLeaf, oldCA := makePair()
	next, _, nextCA := makePair()
	if err := VerifyDockerPairRecoveryTLS(next, nextCA, oldLeaf, oldCA, now); err != nil {
		t.Fatal(err)
	}
	if err := VerifyDockerPairRecoveryTLS(oldInput, oldCA, oldLeaf, oldCA, now); err == nil {
		t.Fatal("original key and CA were accepted as fresh")
	}
	if err := VerifyDockerPairRecoveryTLS(next, oldCA, oldLeaf, oldCA, now); err == nil {
		t.Fatal("wrong CA accepted")
	}
}
