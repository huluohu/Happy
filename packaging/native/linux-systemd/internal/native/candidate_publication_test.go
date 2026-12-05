package native

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"testing"
)

func abortedCandidate(t *testing.T) (*transitionHost, *VerifiedBundle, string, string) {
	t.Helper()
	h, old := transitionFixture(t)
	next := nextBundle(t, old.Manifest)
	h.fail = ManagerReload
	out, e := Upgrade(context.Background(), h, next)
	if e == nil {
		t.Fatal("fault missed")
	}
	h.fail = ""
	if _, e = Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: RestoreOldSelection}); e != nil {
		t.Fatal(e)
	}
	root, e := h.fs.Stat(bundleRelease(next).Directory)
	if e != nil {
		t.Fatal(e)
	}
	return h, next, out.TransactionID, candidatePublicationName(releaseIdentity(bundleRelease(next)), root)
}

func TestReviewCandidateReuseRefusesUnprovenObjects(t *testing.T) {
	for _, mode := range []string{"missing-proof", "malformed-proof", "unknown-proof-field", "wrong-proof-owner", "wrong-source-id", "wrong-source-terminal", "possible-run", "wrong-pin", "missing-member", "changed-bytes", "replaced-file", "foreign-owner", "wrong-directory-mode", "original-ownership", "file-sync", "directory-sync", "proof-sync", "mid-sync-replacement", "bundle-change-during-sync"} {
		t.Run(mode, func(t *testing.T) {
			h, b, original, name := abortedCandidate(t)
			// Change activation history first, so tests must independently check the
			// original archived upgrade rather than merely the current activation.
			if _, e := Start(context.Background(), h, false); e != nil {
				t.Fatal(e)
			}
			if _, e := Stop(context.Background(), h); e != nil {
				t.Fatal(e)
			}
			target, _ := h.fs.resolve(path.Join(ProductionPaths().Control, name))
			originalTarget, _ := h.fs.resolve(path.Join(ProductionPaths().Control, "transactions", original+".json"))
			member := path.Join(bundleRelease(b).Directory, "README.md")
			realMember, _ := h.fs.resolve(member)
			raw, e := os.ReadFile(target)
			if e != nil {
				t.Fatal(e)
			}
			switch mode {
			case "missing-proof":
				e = os.Rename(target, target+".retained")
			case "malformed-proof":
				e = os.WriteFile(target, []byte("{"), 0600)
			case "unknown-proof-field":
				e = os.WriteFile(target, append(append([]byte{}, raw[:len(raw)-1]...), []byte(`,"unexpected":true}`)...), 0600)
			case "wrong-proof-owner", "wrong-source-id":
				var p candidatePublication
				if e = json.Unmarshal(raw, &p); e != nil {
					t.Fatal(e)
				}
				if mode == "wrong-proof-owner" {
					p.Owner.UID++
				} else {
					p.TransactionID = "unrelated"
				}
				e = os.WriteFile(target, mustJSON(p), 0600)
			case "wrong-source-terminal", "possible-run":
				var tx Transaction
				v, re := os.ReadFile(originalTarget)
				if re != nil {
					t.Fatal(re)
				}
				if e = json.Unmarshal(v, &tx); e != nil {
					t.Fatal(e)
				}
				if mode == "possible-run" {
					tx.CandidateMayHaveRun = true
				} else {
					tx.TerminalStatus = "installed_stopped"
				}
				e = os.WriteFile(originalTarget, mustJSON(tx), 0600)
			case "wrong-pin":
				v, re := io.ReadAll(io.NewSectionReader(b.Archive, 0, b.ArchiveSize))
				if re != nil {
					t.Fatal(re)
				}
				gz, re := gzip.NewReader(bytes.NewReader(v))
				if re != nil {
					t.Fatal(re)
				}
				tarBytes, re := io.ReadAll(gz)
				if re != nil {
					t.Fatal(re)
				}
				if re = gz.Close(); re != nil {
					t.Fatal(re)
				}
				var different bytes.Buffer
				writer, re := gzip.NewWriterLevel(&different, gzip.NoCompression)
				if re != nil {
					t.Fatal(re)
				}
				if _, re = writer.Write(tarBytes); re != nil {
					t.Fatal(re)
				}
				if re = writer.Close(); re != nil {
					t.Fatal(re)
				}
				v = different.Bytes()
				b, e = verifyBytes(t, v, digest(v))
				if e != nil {
					t.Fatal(e)
				}
			case "missing-member":
				e = os.Rename(realMember, realMember+".retained")
			case "changed-bytes":
				e = os.WriteFile(realMember, []byte("altered"), 0644)
			case "replaced-file":
				v, re := os.ReadFile(realMember)
				if re != nil {
					t.Fatal(re)
				}
				e = os.WriteFile(realMember+".replacement", v, 0644)
				if e == nil {
					e = os.Rename(realMember+".replacement", realMember)
				}
			case "foreign-owner":
				h.fs.uid[member] = 99
			case "wrong-directory-mode":
				real, _ := h.fs.resolve(path.Join(bundleRelease(b).Directory, "docs"))
				e = os.Chmod(real, 0700)
			case "original-ownership":
				h.fs.uid[ProductionPaths().Data] = 99
			case "file-sync":
				h.fs.fail = "filesync"
				h.fs.failPath = member
			case "directory-sync":
				h.fs.fail = "dirsync"
				h.fs.failPath = bundleRelease(b).Directory
			case "proof-sync":
				h.fs.fail = "filesync"
				h.fs.failPath = name
			case "bundle-change-during-sync":
				h.fs.mutate = func(event string) {
					if event == "filesync:"+realMember {
						h.fs.mutate = nil
						v, re := os.ReadFile(b.Archive.Name())
						if re != nil {
							t.Fatal(re)
						}
						v[len(v)-1] ^= 1
						if re = os.WriteFile(b.Archive.Name(), v, 0600); re != nil {
							t.Fatal(re)
						}
					}
				}
			case "mid-sync-replacement":
				h.fs.mutate = func(event string) {
					if event == "filesync:"+realMember {
						h.fs.mutate = nil
						v, re := os.ReadFile(realMember)
						if re != nil {
							t.Fatal(re)
						}
						if re = os.WriteFile(realMember+".swap", v, 0644); re != nil {
							t.Fatal(re)
						}
						if re = os.Rename(realMember+".swap", realMember); re != nil {
							t.Fatal(re)
						}
					}
				}
			}
			if e != nil {
				t.Fatal(e)
			}
			h.actions = nil
			out, e := Upgrade(context.Background(), h, b)
			if e == nil {
				t.Fatal("unproven candidate accepted", mode, out)
			}
			if len(h.actions) != 0 {
				t.Fatal("manager effect before candidate proof", h.actions)
			}
			if out.TransactionID != "" {
				tx := pendingTx(t, h)
				if tx.CandidateMayHaveRun || tx.SelectedRelease != tx.OldRelease {
					t.Fatal("selected refused candidate")
				}
			}
			if _, e = h.fs.Stat(bundleRelease(b).Directory); e != nil {
				t.Fatal("candidate artifact deleted", e)
			}
		})
	}
}

func TestReviewCandidateNewPublicationAfterRetainedReinstall(t *testing.T) {
	h, old := retainedFixture(t)
	next := nextBundle(t, old.Manifest)
	if out, e := Upgrade(context.Background(), h, next); e != nil {
		t.Fatal(out, e)
	}
	root, e := h.fs.Stat(bundleRelease(next).Directory)
	if e != nil {
		t.Fatal(e)
	}
	name := candidatePublicationName(releaseIdentity(bundleRelease(next)), root)
	before, e := readBounded(h.fs, path.Join(ProductionPaths().Control, name), candidatePublicationLimit)
	if e != nil {
		t.Fatal(e)
	}
	id := publicGate(t, h.transitionHost).InstallID
	if out, e := Uninstall(context.Background(), h); e != nil {
		t.Fatal(out, e)
	}
	if out, e := Install(context.Background(), h, InstallRequest{Bundle: next, ServiceUser: "happy", ReuseRetainedID: id}); e != nil {
		t.Fatal(out, e)
	}
	current, e := h.fs.Stat(bundleRelease(next).Directory)
	if e != nil {
		t.Fatal(e)
	}
	if candidatePublicationName(releaseIdentity(bundleRelease(next)), current) == name {
		t.Fatal("new publication collided with original")
	}
	after, e := readBounded(h.fs, path.Join(ProductionPaths().Control, name), candidatePublicationLimit)
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("old evidence replaced", e)
	}
}

func TestReviewCandidatePublicationSyncUncertainty(t *testing.T) {
	for _, point := range []string{"before-proof", "proof-visible"} {
		t.Run(point, func(t *testing.T) {
			h, old := transitionFixture(t)
			b := nextBundle(t, old.Manifest)
			h.fs.mutate = func(event string) {
				if point == "before-proof" && event == "dirsync:"+ProductionPaths().Releases {
					h.fs.fail = "dirsync"
					h.fs.failPath = ProductionPaths().Releases
				}
				if point == "proof-visible" && len(event) > len("rename:")+len(ProductionPaths().Control)+1 && bytes.HasPrefix([]byte(event), []byte("rename:"+ProductionPaths().Control+"/transactions/candidate-")) {
					h.fs.fail = "dirsync"
					h.fs.failPath = "transactions"
				}
			}
			out, e := Upgrade(context.Background(), h, b)
			if e == nil || !errors.Is(e, ErrOutcomeUnknown) {
				t.Fatal("sync failure not retained", out, e)
			}
			if pendingTx(t, h).CandidateMayHaveRun || len(h.actions) != 0 {
				t.Fatal("failed publication advanced")
			}
			h.fs.fail = ""
			h.fs.mutate = nil
			// The earlier phase has no stopped-inventory proof. Reuse is deliberately
			// unavailable: settlement may not fabricate a safe abort from mere visibility.
			again, e := Upgrade(context.Background(), h, b)
			if e == nil || again.TransactionID != "" {
				t.Fatal("pending publication replayed", again, e)
			}
		})
	}
}
