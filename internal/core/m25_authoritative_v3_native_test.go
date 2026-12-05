//go:build happy_m25_native_proof

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestM25AuthoritativeNativeV3Publish(t *testing.T) {
	for _, fault := range []bool{false, true} {
		name := "exact publication"
		if fault {
			name = "prepared footprint remains fenced"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			seed, _ := fileInitializationGateway(t)
			seed.Close()
			origin, e := OpenLocalIdentity(seed.path, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer origin.Close()
			p, e := origin.g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "owned origin confirmation")
			if e != nil {
				t.Fatal(e)
			}
			review, d, e := origin.g.previewFreshFolderAdmission(p, origin.g.state.Version, initialFolderOwnerAcknowledgement{true, true, true})
			if e != nil {
				t.Fatal(e)
			}
			admit, e := origin.g.admitFreshFolderInMemory(p, review, d)
			if e != nil {
				t.Fatal(e)
			}
			if e = commitClaimedFolderFlightProof(ctx, origin, p, review, d, admit); e != nil {
				t.Fatal(e)
			}
			terminal, e := observeFolderTerminalProof(ctx, origin.root)
			if e != nil || terminal.Job != admit.Job.ID {
				t.Fatal("unverified successful initialization")
			}
			main := privateTestBytes(t, origin.g.path)
			path := filepath.Join(origin.directory, privateFileRootName)
			b := admit.Plan.Binding
			format := fb.NewNativeV3FixtureFormat(b.OwnerID, b.Epoch, b.StoreID, b.Incarnation, sha256.Sum256(main))
			handle, e := OpenPrivateFileStorage(path)
			if e != nil {
				t.Fatal(e)
			}
			s, e := format.Open(handle)
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			owner := ft.NewAccess(ft.Claims{OwnerID: b.OwnerID, Epoch: b.Epoch, IdentityVersion: admit.Plan.BookVersion, SessionBinding: "bound publication fixture", ExpiresAt: time.Now().Add(time.Hour)}, nil)
			raw := func() []byte { return privateTestBytes(t, filepath.Join(path, "index.json")) }
			observe := func() (fb.NativeV3FixtureState, [32]byte) {
				t.Helper()
				actual := raw()
				sha := sha256.Sum256(actual)
				got, e := format.Observe(fb.Image{Identity: fb.ImageIdentity{Present: true, SHA256: sha}, Raw: actual})
				if e != nil {
					t.Fatal("invalid native current phase")
				}
				if _, e = fb.ValidateImage(actual, b.StoreID); e == nil {
					t.Fatal("ordinary legacy reader accepted phase")
				}
				return got, sha
			}
			contents := []byte("one actual native authoritative v3 publication")
			init, _ := observe()
			stage, e := s.Reserve(owner, "owned.txt", int64(len(contents)))
			if e != nil {
				t.Fatal(e)
			}
			reserved, _ := observe()
			if reserved.Generation != init.Generation+1 || reserved.StageState != "reserved" {
				t.Fatalf("reserved image: %+v", reserved)
			}
			if _, e = s.Upload(ctx, owner, stage.ID, bytes.NewReader(contents)); e != nil {
				t.Fatal(e)
			}
			pre, preSHA := observe()
			if pre.StageState != "ready" || pre.Generation <= reserved.Generation {
				t.Fatalf("uploaded image: %+v", pre)
			}
			plan, e := s.Preview(owner, fb.Mutation{Operation: "publish", Version: pre.CatalogVersion, StageID: stage.ID})
			if e != nil {
				t.Fatal(e)
			}
			h := sha256.Sum256(contents)
			if plan.After.SHA256 != hex.EncodeToString(h[:]) || plan.StageID == nil || *plan.StageID != stage.ID || !time.Now().Before(plan.ExpiresAt) {
				t.Fatal("original publication plan mismatch")
			}
			_, unchanged := observe()
			if unchanged != preSHA {
				t.Fatal("preview wrote before approved admission")
			}
			native := handle.(*privateFileStorage)
			writes := 0
			native.fault = func(at string) error {
				if at == "before_rename" {
					writes++
					if writes == 2 && fault {
						return errors.New("owned terminal publication uncertainty")
					}
				}
				return nil
			}
			const key = "k-00000000000000000000000000000004"
			r, e := s.Execute(owner, plan.ID, key)
			final, outer := observe()
			if writes != 2 {
				t.Fatal("expected one native CAS per prepared and terminal phase", writes)
			}
			if fault {
				if e == nil || r.Status == "committed" || final.Pending != 1 || final.Files != 0 || final.Generation != pre.Generation+1 {
					t.Fatal("prepared publication exposed success or data", e)
				}
				if got, e := s.List(owner); e == nil && len(got.Items) != 0 {
					t.Fatal("pending publication was readable")
				}
				if got, e := s.Execute(owner, plan.ID, key); e == nil && got.Status == "committed" {
					t.Fatal("prepared operation replayed")
				}
				if fresh := raw(); sha256.Sum256(fresh) != outer {
					t.Fatal("refused replay wrote native bytes")
				}
			} else if e != nil || r.Status != "committed" || r.PlanID != plan.ID || r.PlanDigest != plan.Digest || final.Pending != 0 || final.Files != 1 || final.Generation != pre.Generation+2 {
				t.Fatal("actual authoritative final publication missing", e)
			}
			if e = s.Close(); e != nil {
				t.Fatal(e)
			}
			read, e := OpenPrivateFileInspection(path)
			if e != nil {
				t.Fatal(e)
			}
			v, e := format.InspectPublished(ctx, read, outer, pre, r, key)
			if er := read.Close(); er != nil {
				t.Fatal(er)
			}
			if fault {
				if e == nil || len(v.Files) > 0 {
					t.Fatal("strict fresh read published pending custody")
				}
			} else {
				if e != nil || len(v.Files) != 1 || v.Files[0] != r.After {
					t.Fatal("strict fresh v3 reader did not verify actual native final publication", e)
				}
				h, e := OpenPrivateFileStorage(path)
				if e != nil {
					t.Fatal(e)
				}
				reopened, e := format.Open(h)
				if e != nil {
					h.Close()
					t.Fatal(e)
				}
				defer reopened.Close()
				fresh := ft.NewAccess(ft.Claims{OwnerID: b.OwnerID, Epoch: b.Epoch, IdentityVersion: admit.Plan.BookVersion, SessionBinding: "new scoped publication reader", ExpiresAt: time.Now().Add(time.Hour)}, nil)
				old, e := reopened.Receipt(fresh, plan.ID)
				var blob bytes.Buffer
				if e != nil || !reflect.DeepEqual(old, r) || reopened.Download(ctx, fresh, fb.DownloadRequest{FileID: r.FileID, Revision: r.After.Revision, SHA256: r.After.SHA256}, &blob) != nil || !bytes.Equal(blob.Bytes(), contents) {
					t.Fatal("fresh exact scoped receipt/blob failed")
				}
			}
			if !bytes.Equal(main, privateTestBytes(t, origin.g.path)) {
				t.Fatal("media fixture rewrote original main anchor")
			}
		})
	}
}
