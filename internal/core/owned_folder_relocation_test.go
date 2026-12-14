package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

func TestDSMRelocationLiveOwner(t *testing.T) {
	g, p := fileInitializationGateway(t)
	if g.relocationOwner(p) {
		t.Fatal("login proof is not an issued session")
	}
	if _, err := g.IssueManagementSession(p); err != nil {
		t.Fatal(err)
	}
	if !g.relocationOwner(p) {
		t.Fatal("fresh original owner refused")
	}
	for _, key := range []string{"actor", "epoch", "version", "session", "scope", "role"} {
		q := p
		switch key {
		case "actor":
			q.Actor += "x"
		case "epoch":
			q.IdentityEpoch += "x"
		case "version":
			q.AuthVersion++
		case "session":
			q.Session += "x"
		case "scope":
			q.Scoped = true
		case "role":
			q.Role = "viewer"
		}
		if g.relocationOwner(q) {
			t.Fatal(key)
		}
	}
	g.mu.Lock()
	created := p.authority.created
	p.authority.created = g.now().Add(-6 * time.Minute)
	g.mu.Unlock()
	if g.relocationOwner(p) {
		t.Fatal("stale owner")
	}
	g.mu.Lock()
	p.authority.created = created
	g.mu.Unlock()
	calls := 0
	err := g.ReviewDSMRelocation(context.Background(), p, func(context.Context) (DSMRelocationInput, error) {
		calls++
		g.RevokeAccountSession(p)
		return DSMRelocationInput{Store: "fs-" + strings.Repeat("1", 32)}, nil
	}, func(DSMRelocationReview) string { t.Fatal("prompt after revocation"); return "" })
	if err == nil || calls != 1 {
		t.Fatal("revocation during preflight")
	}
	if err := g.ReviewDSMRelocation(context.Background(), p, func(context.Context) (DSMRelocationInput, error) {
		t.Fatal("read after revocation")
		return DSMRelocationInput{}, nil
	}, func(DSMRelocationReview) string { t.Fatal("prompt after revocation"); return "" }); err == nil {
		t.Fatal("retired session")
	}
}

func TestDSMRelocationReviewIsOnce(t *testing.T) {
	for _, which := range []string{"exact", "new-session", "changed-version", "new-mount", "new-store", "changed-index", "changed-receipt", "changed-target", "changed-registration", "cancel", "expire", "stale-token", "revoked", "rollback"} {
		now := time.Unix(1000, 0)
		count := 0
		observe := func() (relocationSnapshot, bool) {
			count++
			v := relocationSnapshot{review: DSMRelocationReview{Store: "original"}, authority: "first", mount: 5, identity: 1}
			if count == 2 {
				switch which {
				case "new-session":
					v.authority = "second"
				case "changed-version":
					v.identity++
				case "new-mount":
					v.mount++
				case "new-store":
					v.review.Store = "other"
				case "changed-index":
					v.review.Index[0]++
				case "changed-receipt":
					v.review.Receipt[0]++
				case "changed-target":
					v.review.Target.Inode++
				case "changed-registration":
					v.review.Registration[0]++
				case "revoked":
					return v, false
				case "expire":
					now = now.Add(90 * time.Second)
				case "rollback":
					now = now.Add(-time.Second)
				}
			}
			return v, true
		}
		ok := reviewRelocation(func() time.Time { return now }, observe, func(v DSMRelocationReview) string {
			if v.ID != "one" || !v.Expires.Equal(time.Unix(1090, 0)) {
				t.Fatal(which)
			}
			if which == "cancel" {
				return ""
			}
			if which == "stale-token" {
				return "old"
			}
			return v.ID
		}, "one")
		if ok != (which == "exact") {
			t.Fatal(which)
		}
	}
}

func TestDSMRelocationExactV2(t *testing.T) {
	pin := sha256.Sum256([]byte("owned"))
	digest := hex.EncodeToString(pin[:])
	m := relocationMember{0600, digest, 5}
	r := relocationReceipt{Binary: digest, Format: "happy-dsm-stopped-pair-v2", Observation: digest, Registration: digest}
	r.Archives.App, r.Archives.Media = digest, digest
	r.Members.Media = map[string]relocationMember{"index.json": m}
	r.Members.App = map[string]relocationMember{}
	for _, n := range []string{"state.json", "state.json.identity-required", ownedFolderRegistrationName, "password-policy.json", "management-tls.json", "management-ca.pem"} {
		r.Members.App[n] = m
	}
	marker := sha256.Sum256([]byte(identityMarker))
	r.Members.App["state.json.identity-required"] = relocationMember{0600, hex.EncodeToString(marker[:]), int64(len(identityMarker))}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	input := DSMRelocationInput{ReceiptJSON: raw, Receipt: sha256.Sum256(raw), Registration: pin, Target: DSMRelocationTarget{pin, pin, 1, 2, 3}}
	if _, ok := input.checkedReceipt(); !ok {
		t.Fatal("canonical V2")
	}
	for _, v := range [][]byte{raw[:len(raw)-1], append([]byte(" "), raw...), append([]byte("{\"format\":\"x\","), raw[1:]...)} {
		bad := input
		bad.ReceiptJSON = v
		bad.Receipt = sha256.Sum256(v)
		if _, ok := bad.checkedReceipt(); ok {
			t.Fatal("noncanonical or duplicate")
		}
	}
	for _, key := range []string{"registration", "receipt", "mount", "installation", "directory"} {
		bad := input
		switch key {
		case "registration":
			bad.Registration[0]++
		case "receipt":
			bad.Receipt[0]++
		case "mount":
			bad.Target.MountID = 0
		case "installation":
			bad.Target.Installation = [32]byte{}
		case "directory":
			bad.Target.Directory = [32]byte{}
		}
		if _, ok := bad.checkedReceipt(); ok {
			t.Fatal(key)
		}
	}
}

type relocationReadFixture struct {
	fb.ReadStorage
	index, data []byte
	blob        fb.BlobID
}

func (f relocationReadFixture) Load() (fb.Image, error) {
	return fb.Image{Identity: fb.ImageIdentity{Present: true, SHA256: sha256.Sum256(f.index)}, Raw: bytes.Clone(f.index)}, nil
}
func (f relocationReadFixture) Scan() (fb.Inventory, error) {
	n := int64(len(f.data))
	return fb.Inventory{PayloadBytes: n, Entries: []fb.Entry{{Name: "index.json", Kind: "file", Bytes: int64(len(f.index))}, {Name: string(f.blob), Kind: "file", Bytes: n}}}, nil
}

type relocationReader struct{ *bytes.Reader }

func (relocationReader) Verify() error { return nil }
func (relocationReader) Close() error  { return nil }
func (f relocationReadFixture) OpenBlob(id fb.BlobID) (fb.BlobReader, error) {
	if id != f.blob {
		return nil, os.ErrNotExist
	}
	return relocationReader{bytes.NewReader(f.data)}, nil
}

type relocationAccess struct{ fb.Access }

func (relocationAccess) Check() error { return nil }

func TestDSMRelocationCatalogAndBytes(t *testing.T) {
	b := ownedFolderRegistration{FolderBinding: fb.FolderBinding{Store: "fs-" + strings.Repeat("1", 32), Owner: strings.Repeat("2", 64), Epoch: strings.Repeat("3", 64), LargeMediaProfile: fb.MountedFolderMediaProfile}, MediaRoot: "/synthetic"}
	f := relocationReadFixture{data: []byte("owned"), blob: fb.BlobID("b-" + strings.Repeat("4", 32))}
	item := fb.Item{ID: "f-" + strings.Repeat("5", 32), Name: "owned.wav", Bytes: 5, SHA256: fmt.Sprintf("%x", sha256.Sum256(f.data)), Revision: 1}
	itemRaw, e := json.Marshal(item)
	if e != nil {
		t.Fatal(e)
	}
	binding, e := json.Marshal(b.FolderBinding)
	if e != nil {
		t.Fatal(e)
	}
	child := "d-" + strings.Repeat("6", 32)
	f.index = []byte(fmt.Sprintf(`{"format":"happy-owned-folders-v9","index":{"schema":1,"storeId":%q,"generation":4,"catalogVersion":0,"records":[{"ownerId":%q,"ownerEpoch":%q,"blobId":%q,"item":%s}],"stages":[],"intents":[],"receipts":[]},`+
		`"namespace":{"binding":%s,"version":3,"nodes":{%q:{"Parent":"root","Name":"media","Rev":2},"root":{"Parent":"","Name":"root","Rev":2}},"files":{%q:%q}}}`, b.Store, b.Owner, b.Epoch, f.blob, itemRaw, binding, child, item.ID, child))
	members := map[string]relocationMember{string(f.blob): {0600, item.SHA256, 5}, "index.json": {0600, fmt.Sprintf("%x", sha256.Sum256(f.index)), int64(len(f.index))}}
	var review DSMRelocationReview
	if !matchRelocationContent(f, relocationAccess{}, b, members, &review) || review.Files != 1 || review.Bytes != 5 {
		t.Fatal("matching canonical owner library refused")
	}
	other := b
	other.Owner = strings.Repeat("7", 64)
	if matchRelocationContent(f, relocationAccess{}, other, members, &DSMRelocationReview{}) {
		t.Fatal("foreign library")
	}
	f.data = []byte("other")
	if matchRelocationContent(f, relocationAccess{}, b, members, &DSMRelocationReview{}) {
		t.Fatal("same-length changed blob")
	}
}
