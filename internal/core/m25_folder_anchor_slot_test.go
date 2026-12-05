//go:build happy_m25_native_proof && (linux || darwin)

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func commitClaimedFolderAnchorProof(ctx context.Context, c *LocalIdentity, p Principal, review *initialFolderOwnerReview, digest string, a initialFolderOwnerAdmission) (*folderReadAnchorWitness, error) {
	var w *folderReadAnchorWitness
	e := commitClaimedFolderFlightObservedProof(ctx, c, p, review, digest, a, func(main, media [32]byte, receipt folderTerminalReceiptProof) {
		manifest := folderReadStartupManifest{1, "fresh-v3-read-only", a.Plan.Binding, main, digest, receipt}
		raw, e := json.Marshal(manifest)
		dev, ino := folderRootNumber(c.directoryInfo)
		if e != nil || ino == 0 {
			return
		}
		record := folderReadAnchorRecord{Schema: 1, Mode: manifest.Mode, Binding: manifest.Binding, PlanID: a.Plan.PlanID, JobID: a.Job.ID, ReviewDigest: digest,
			Main: main, Media: media, Manifest: sha256.Sum256(raw), NativeDevice: dev, NativeInode: ino}
		if !validFolderReadAnchorRecord(record) {
			return
		}
		w = &folderReadAnchorWitness{dataRoot: c.directory, dataIdentity: c.directoryInfo, record: record, manifest: raw}
		w.self = w
	})
	if e != nil {
		return nil, e
	}
	if w == nil {
		return nil, fail("files_storage_unavailable")
	}
	return w, nil
}

func TestM25FolderAnchorSlot(t *testing.T) {
	for _, tc := range []string{"exact reopen", "native outcome uncertain", "preexisting partial slot", "final directory sync uncertain"} {
		t.Run(tc, func(t *testing.T) {
			ctx := context.Background()
			prior, _ := fileInitializationGateway(t)
			prior.Close()
			c, e := OpenLocalIdentity(prior.path, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			dir := c.directory
			owner, e := c.g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "fresh trust slot")
			if e != nil {
				t.Fatal(e)
			}
			review, digest, e := c.g.previewFreshFolderAdmission(owner, c.g.state.Version, initialFolderOwnerAcknowledgement{true, true, true})
			if e != nil {
				t.Fatal(e)
			}
			a, e := c.g.admitFreshFolderInMemory(owner, review, digest)
			if e != nil {
				t.Fatal(e)
			}
			trust := localPrivateDir(t)
			trustRoot, e := openLocalPrivateInputRoot(trust)
			if e != nil {
				t.Fatal(e)
			}
			defer trustRoot.Close()
			slot, e := newFolderReadAnchorSlot(trustRoot)
			if e != nil {
				t.Fatal(e)
			}
			if _, e := slot.open(ctx, dir); e == nil {
				t.Fatal("unset slot exposed data")
			}
			sentinel := errors.New("owned terminal already renamed")
			if tc == "native outcome uncertain" {
				n := 0
				c.fault = func(v string) error {
					if v == "state.after-rename" {
						n++
						if n == 2 {
							return sentinel
						}
					}
					return nil
				}
			}
			w, e := commitClaimedFolderAnchorProof(ctx, c, owner, review, digest, a)
			if tc == "native outcome uncertain" {
				if !errors.Is(e, sentinel) || w != nil {
					t.Fatal("uncertain origin minted trust", e)
				}
				if _, e := observeFolderTerminalProof(ctx, c.root); e != nil {
					t.Fatal("control expected cold terminal bytes", e)
				}
				if e = slot.install(ctx, w); e == nil {
					t.Fatal("missing witness installed trust")
				}
				if _, e := trustRoot.Lstat(trustAnchorRecord); !os.IsNotExist(e) {
					t.Fatal("uncertain origin wrote slot")
				}
				return
			}
			if e != nil || w == nil {
				t.Fatal("successful actual origin didn't mint witness", e)
			}
			dataConfig := filepath.Join(dir, folderReadStartupManifestName)
			privateTestWrite(t, dataConfig, w.manifest)
			index := filepath.Join(dir, privateFileRootName, "index.json")
			main, media := privateTestBytes(t, prior.path), privateTestBytes(t, index)
			if sha256.Sum256(main) != w.record.Main || sha256.Sum256(media) != w.record.Media {
				t.Fatal("continuation did not bind exact atomic outputs")
			}
			if tc == "preexisting partial slot" {
				privateTestWrite(t, filepath.Join(trust, trustAnchorPending), []byte("pending\n"))
				if e := slot.install(ctx, w); e == nil {
					t.Fatal("pending record overwritten")
				}
				if _, e := slot.open(ctx, dir); e == nil {
					t.Fatal("partial record opened")
				}
				if _, e := trustRoot.Lstat(trustAnchorRecord); !os.IsNotExist(e) {
					t.Fatal("failed installation exposed anchor")
				}
				return
			}
			// A directory within the candidate is never operator trust.
			embedded := filepath.Join(dir, "embedded-trust")
			if os.Mkdir(embedded, 0700) != nil {
				t.Fatal("fixture nested dir")
			}
			nested, e := openLocalPrivateInputRoot(embedded)
			if e != nil {
				t.Fatal(e)
			}
			defer nested.Close()
			inside, e := newFolderReadAnchorSlot(nested)
			if e != nil || inside.install(ctx, w) == nil {
				t.Fatal("same data root trust accepted", e)
			}
			if tc == "final directory sync uncertain" {
				checked := false
				slot.finalSync = func(fd *os.File) error {
					info, err := fd.Stat()
					_, missing := trustRoot.Lstat(trustAnchorPending)
					_, present := trustRoot.Lstat(trustAnchorRecord)
					checked = err == nil && os.SameFile(info, slot.identity) && os.IsNotExist(missing) && present == nil
					return sentinel
				}
				code := func(e error) bool { var x *Error; return errors.As(e, &x) && x.Code == "files_storage_uncertain" }
				if e = slot.install(ctx, w); !code(e) || !checked {
					t.Fatal("final sync could report success/used wrong descriptor", e)
				}
				if _, e = slot.open(ctx, dir); !code(e) {
					t.Fatal("same slot exposed uncertain publication", e)
				}
				if e = slot.install(ctx, w); !code(e) {
					t.Fatal("same slot retried uncertainty", e)
				}
				if !bytes.Equal(main, privateTestBytes(t, prior.path)) || !bytes.Equal(media, privateTestBytes(t, index)) {
					t.Fatal("uncertain trust touched origin")
				}
				return
			}
			if e = slot.install(ctx, w); e != nil {
				t.Fatal("trusted external slot install", e)
			}
			if slot.install(ctx, w) == nil {
				t.Fatal("single-use witness replayed")
			}
			if _, write := commitClaimedFolderAnchorProof(ctx, c, owner, review, digest, a); write == nil {
				t.Fatal("native continuation replayed")
			}
			trusted := privateTestBytes(t, filepath.Join(trust, trustAnchorRecord))
			c.Close()
			trustRoot.Close()
			again, e := openLocalPrivateInputRoot(trust)
			if e != nil {
				t.Fatal(e)
			}
			defer again.Close()
			ext, e := newFolderReadAnchorSlot(again)
			if e != nil {
				t.Fatal(e)
			}
			if _, e := ext.open(ctx, localPrivateDir(t)); e == nil {
				t.Fatal("foreign restore root accepted")
			}
			lease, e := ext.open(ctx, dir)
			if e != nil {
				t.Fatal("cold trusted anchor failed", e)
			}
			defer lease.Close()
			wrong, e := openLocalPrivateInputRoot(localPrivateDir(t))
			if e != nil {
				t.Fatal(e)
			}
			defer wrong.Close()
			if !heldFolderAnchorRoot(lease, w.record) || heldFolderAnchorRoot(&folderReadStartupLease{root: wrong}, w.record) {
				t.Fatal("held descriptor not authoritative")
			}
			var f folderMainTerminalProof
			if json.Unmarshal(main, &f) != nil {
				t.Fatal("owned terminal framing")
			}
			start, e := observeFolderMainPreparation(f.Prepare)
			if e != nil {
				t.Fatal(e)
			}
			book, e := localDecodeState(start.Base)
			if e != nil {
				t.Fatal(e)
			}
			g := &Gateway{state: book, now: time.Now}
			defer g.Close()
			live, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "fresh auth after trust reopen")
			if e != nil {
				t.Fatal(e)
			}
			h, e := pinFolderReadiness(ctx, lease, g)
			if e != nil {
				t.Fatal(e)
			}
			if dto, e := h.project(ctx, live); e != nil || dto.Namespace.Root != "root" {
				t.Fatal("trusted readiness unavailable", e)
			}
			lease.Close()
			if rejected, stamp, e := openAnchoredReadSession(ctx, ext, dir, "fixture-owner", "wrong synthetic password"); e == nil || rejected != nil || stamp != "" {
				t.Fatal("bad login minted a session")
			}
			actual, stamp, e := openAnchoredReadSession(ctx, ext, dir, "fixture-owner", "synthetic persistent identity fixture")
			if e != nil || stamp == "" {
				t.Fatal("real anchored auth failed", e)
			}
			defer actual.Close()
			if competing, _, e := openAnchoredReadSession(ctx, ext, dir, "fixture-owner", "synthetic persistent identity fixture"); e == nil || competing != nil {
				t.Fatal("competing anchored lease opened")
			}
			deny := func(stamp string) {
				if got, e := actual.ready(ctx, stamp); e == nil || got != (folderReadiness{}) {
					t.Fatal("unauthorized readiness")
				}
			}
			deny(NewID())
			if got, e := actual.ready(ctx, stamp); e != nil || got.Namespace.Root != "root" {
				t.Fatal("anchored native readiness", e)
			}
			pending := filepath.Join(trust, trustAnchorPending)
			privateTestWrite(t, pending, []byte("pending\n"))
			deny(stamp)
			if e = os.Remove(pending); e != nil {
				t.Fatal(e)
			}
			privateTestWrite(t, filepath.Join(trust, trustAnchorRecord), []byte("{}"))
			deny(stamp)
			privateTestWrite(t, filepath.Join(trust, trustAnchorRecord), trusted)
			actual.revoke()
			deny(stamp)
			actual.Close()
			actual.Close()
			deny(stamp)
			next, nextStamp, e := openAnchoredReadSession(ctx, ext, dir, "fixture-owner", "synthetic persistent identity fixture")
			if e != nil {
				t.Fatal("close failed to release exact lease", e)
			}
			defer next.Close()
			if nextStamp == stamp {
				t.Fatal("reused session stamp")
			}
			if got, e := next.ready(ctx, stamp); e == nil || got != (folderReadiness{}) {
				t.Fatal("stale stamped session resumed")
			}
			if got, e := next.ready(ctx, nextStamp); e != nil || got.Namespace.Root != "root" {
				t.Fatal("new bound session failed", e)
			}

			if !bytes.Equal(main, privateTestBytes(t, prior.path)) || !bytes.Equal(media, privateTestBytes(t, index)) ||
				!bytes.Equal(trusted, privateTestBytes(t, filepath.Join(trust, trustAnchorRecord))) {
				t.Fatal("trust reads changed candidate/state")
			}
		})
	}
}

func TestM25FolderTerminalStrictTime(t *testing.T) {
	admitted := time.Date(2026, 11, 22, 23, 0, 0, 0, time.UTC)
	if validFolderTerminalCompletion(admitted, admitted) || validFolderTerminalCompletion(admitted.Add(-time.Nanosecond), admitted) ||
		!validFolderTerminalCompletion(admitted.Add(time.Nanosecond), admitted) {
		t.Fatal("terminal time is not strictly later")
	}
}

// Generates the actual anchored pair directly at the private transport fixture
// path; never copies or rewrites a different physical root's identity.
func TestM25PrepareAnchoredHTTPFixture(t *testing.T) {
	base := os.Getenv("HAPPY_M25_ANCHORED_HTTP_FIXTURE")
	if base == "" {
		t.Skip("ordered owned fixture not requested")
	}
	parent, e := openLocalPrivateInputRoot(base)
	if e != nil {
		t.Fatal(e)
	}
	defer parent.Close()
	for _, n := range []string{"data", "trust"} {
		if e = parent.Mkdir(n, 0700); e != nil {
			t.Fatal(e)
		}
	}
	data, trust := filepath.Join(base, "data"), filepath.Join(base, "trust")
	path := filepath.Join(data, "state.json")
	early, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer early.Close()
	if e = early.installIdentity(fixtureIdentity(t)); e != nil {
		t.Fatal(e)
	}
	early.Close()
	c, e := OpenLocalIdentity(path, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	p, e := c.g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "owned anchor source")
	if e != nil {
		t.Fatal(e)
	}
	rd, confirm, e := c.g.previewFreshFolderAdmission(p, c.g.state.Version, initialFolderOwnerAcknowledgement{true, true, true})
	if e != nil {
		t.Fatal(e)
	}
	admitted, e := c.g.admitFreshFolderInMemory(p, rd, confirm)
	if e != nil {
		t.Fatal(e)
	}
	witness, e := commitClaimedFolderAnchorProof(t.Context(), c, p, rd, confirm, admitted)
	if e != nil {
		t.Fatal(e)
	}
	privateTestWrite(t, filepath.Join(data, folderReadStartupManifestName), witness.manifest)
	owned, e := openLocalPrivateInputRoot(trust)
	if e != nil {
		t.Fatal(e)
	}
	defer owned.Close()
	slot, e := newFolderReadAnchorSlot(owned)
	if e != nil {
		t.Fatal(e)
	}
	if e = slot.install(t.Context(), witness); e != nil {
		t.Fatal(e)
	}
}
