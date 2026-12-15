//go:build happy_m25_native_proof

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

func TestM25BoundInitialNativePair(t *testing.T) {
	for _, name := range []string{"exact held pair", "crossed incarnation", "legacy media", "no media", "foreign inventory", "wrong media digest", "management hash mismatch", "initializing never ready", "wrong raw marker"} {
		t.Run(name, func(t *testing.T) {
			g, _ := fileInitializationGateway(t)
			g.Close()
			dir := filepath.Dir(g.path)
			stateRaw := privateTestBytes(t, g.path)
			st, e := localDecodeState(stateRaw)
			if e != nil || st.Identity == nil {
				t.Fatal("invalid enrolled fixture")
			}
			owner := st.Identity.Accounts()[0]
			hash := sha256.Sum256(stateRaw)
			root, e := openLocalPrivateInputRoot(dir)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()

			b := initialFolderGuardBinding{owner.ID, st.Identity.Epoch(), folderNativeID, "mi-" + strings.Repeat("2", 32)}
			frame := func(incarnation string) []byte {
				return []byte(fmt.Sprintf(`{"schema":3,"binding":{"ownerId":%q,"ownerEpoch":%q,"storeId":%q,"mediaIncarnation":%q},"generation":1,"catalogVersion":0,"current":{"files":[],"stages":[],"intents":[],"receipts":[]},"namespace":{"root":{"id":"root","revision":1},"folders":[],"placements":[]}}`, b.OwnerID, b.Epoch, b.StoreID, incarnation))
			}
			expected := frame(b.Incarnation)
			d := sha256.Sum256(expected)
			approved := hex.EncodeToString(d[:])
			if name == "wrong media digest" {
				approved = strings.Repeat("9", 64)
			}
			now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
			plan := initialFolderGuardPlan{initialFolderPurpose, initialFolderGuardFormat, b, strings.Repeat("3", 48), strings.Repeat("4", 48), st.Version, st.Identity.Version(), owner.AuthVersion, now.Add(-time.Second), now.Add(time.Minute), approved}
			digestRaw, _ := json.Marshal(plan)
			digest := sha256.Sum256(digestRaw)
			status, phase := "succeeded", "ready"
			if name == "initializing never ready" {
				status, phase = "running", "initializing"
			}
			job := initialFolderGuardJob{plan.JobID, plan.PlanID, plan.Purpose, owner.ID, st.Version, hex.EncodeToString(digest[:]), status, now}
			proofDigest := approved
			if phase != "ready" {
				proofDigest = ""
			}
			raw, _ := json.Marshal(initialFolderGuard{1, plan.Format, plan.Purpose, b, plan.PlanID, plan.JobID, phase, status, st.Version, st.Identity.Version(), owner.AuthVersion, job.PlanDigest, proofDigest})
			if name == "wrong raw marker" {
				raw = append(bytes.Clone(raw), '\n')
			}
			path := filepath.Join(dir, privateFileRootName)
			if name != "no media" {
				native, e := CreatePrivateFileStorage(path)
				if e != nil {
					t.Fatal(e)
				}
				payload := expected
				if name == "crossed incarnation" {
					payload = frame("mi-" + strings.Repeat("a", 32))
				}
				if name == "legacy media" {
					payload, e = fb.InitialImage(b.StoreID)
					if e != nil {
						t.Fatal(e)
					}
				}
				privateTestCommit(t, native, fb.ImageIdentity{}, payload)
				if e = native.Close(); e != nil {
					t.Fatal(e)
				}
				if name == "foreign inventory" {
					privateTestWrite(t, filepath.Join(path, "b-"+strings.Repeat("b", 32)), []byte("owned extra blob"))
				}
			}

			inventory := func() map[string]struct {
				Info os.FileInfo
				Sum  [32]byte
			} {
				t.Helper()
				out := map[string]struct {
					Info os.FileInfo
					Sum  [32]byte
				}{}
				e := filepath.WalkDir(dir, func(p string, entry os.DirEntry, err error) error {
					if err != nil {
						return err
					}
					i, e := entry.Info()
					if e != nil {
						return e
					}
					row := struct {
						Info os.FileInfo
						Sum  [32]byte
					}{Info: i}
					if !entry.IsDir() {
						row.Sum = sha256.Sum256(privateTestBytes(t, p))
					}
					out[p] = row
					return nil
				})
				if e != nil {
					t.Fatal(e)
				}
				return out
			}
			before := inventory()
			if name == "management hash mismatch" {
				hash[0] ^= 1
			}
			got, e := inspectBoundInitialFolderPair(context.Background(), root, hash, raw, plan, []initialFolderGuardJob{job}, now)
			if name == "exact held pair" {
				if e != nil || got.Phase != "ready" || got.Binding != b || got.MediaFingerprint != approved {
					t.Fatalf("verified native pair: %+v %v", got, e)
				}
			} else if e == nil || got != (initialFolderGuard{}) {
				t.Fatalf("refusal qualified data: %+v %v", got, e)
			}
			after := inventory()
			if len(before) != len(after) {
				t.Fatal("inventory changed")
			}
			for n, a := range before {
				b, ok := after[n]
				if !ok || !os.SameFile(a.Info, b.Info) || a.Info.Mode() != b.Info.Mode() || a.Info.Size() != b.Info.Size() || !a.Info.ModTime().Equal(b.Info.ModTime()) || !reflect.DeepEqual(a.Sum, b.Sum) {
					t.Fatal("held native pair changed inventory or byte identity")
				}
			}
		})
	}
}
