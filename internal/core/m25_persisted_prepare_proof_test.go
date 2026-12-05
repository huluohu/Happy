//go:build happy_m25_native_proof

package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

func TestM25NativePersistedMainPreparation(t *testing.T) {
	for _, tc := range []struct {
		name, failAt         string
		outer, attachFixture bool
	}{
		{"committed before companion", "", true, false},
		{"committed exact cold companion cannot promote", "", true, true},
		{"failure before replacement", "state.before-rename", false, false},
		{"uncertain after replacement", "state.after-rename", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, p := fileInitializationGateway(t)
			g.mu.Lock()
			authErr := g.fileInitializationAuthorityLocked(p)
			g.mu.Unlock()
			if authErr != nil {
				t.Fatal(authErr)
			}
			g.Close()
			dir := filepath.Dir(g.path)
			statePath, media := g.path, filepath.Join(dir, privateFileRootName)
			base := privateTestBytes(t, statePath)
			c, e := OpenLocalIdentity(statePath, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			b := initialFolderGuardBinding{p.Actor, p.IdentityEpoch, folderNativeID, "mi-" + strings.Repeat("2", 32)}
			frame := []byte(fmt.Sprintf(`{"schema":3,"binding":{"ownerId":%q,"ownerEpoch":%q,"storeId":%q,"mediaIncarnation":%q},"generation":1,"catalogVersion":0,"current":{"files":[],"stages":[],"intents":[],"receipts":[]},"namespace":{"root":{"id":"root","revision":1},"folders":[],"placements":[]}}`, b.OwnerID, b.Epoch, b.StoreID, b.Incarnation))
			digest := sha256.Sum256(frame)
			now := time.Now().UTC()
			plan := initialFolderGuardPlan{initialFolderPurpose, initialFolderGuardFormat, b, NewID(), NewID(), c.g.state.Version, c.g.state.Identity.Version(), p.AuthVersion, now.Add(-time.Second), now.Add(time.Minute), hex.EncodeToString(digest[:])}
			calls := 0
			stop := errors.New("owned native atomic proof checkpoint")
			c.fault = func(s string) error {
				if s == tc.failAt {
					calls++
					return stop
				}
				return nil
			}
			e = commitFolderMainPreparationProof(c, plan, now)
			if tc.failAt == "" && e != nil || tc.failAt != "" && (!errors.Is(e, stop) || calls != 1) {
				t.Fatalf("native prepare: %v", e)
			}
			after := privateTestBytes(t, statePath)
			if e = commitFolderMainPreparationProof(c, plan, now); e == nil || !bytes.Equal(after, privateTestBytes(t, statePath)) {
				t.Fatal("proved request replayed")
			}
			if _, e := os.Lstat(media); !os.IsNotExist(e) {
				t.Fatal("main prepare created companion")
			}
			c.Close()

			root, e := openLocalPrivateInputRoot(dir)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()
			cold, e := localRead(root, "state.json", stateMaxBytes)
			if e != nil || !bytes.Equal(cold, after) {
				t.Fatal("cold state altered", e)
			}
			if !tc.outer {
				if !bytes.Equal(base, cold) {
					t.Fatal("failed pre-rename changed incumbent bytes")
				}
				if _, e = localDecodeState(cold); e != nil {
					t.Fatal("incumbent state refused after before-rename", e)
				}
				return
			}
			reopened, e := observeFolderMainPreparation(cold)
			if e != nil || !bytes.Equal(reopened.Base, base) || reopened.Plan != plan ||
				reopened.Job.Status != "running" || reopened.Guard.Phase != "initializing" || reopened.Guard.MediaFingerprint != "" {
				t.Fatal("durable exact prepare did not reopen as initializing", e)
			}
			if _, e = localDecodeState(cold); e == nil {
				t.Fatal("legacy local decode accepted proof outer")
			}
			if _, e = load(statePath); e == nil {
				t.Fatal("incumbent state reader accepted proof outer")
			}
			for _, bad := range [][]byte{
				append(bytes.Clone(cold), '\n'),
				bytes.Replace(cold, []byte(`"schema":37`), []byte(`"schema":37,"schema":37`), 1),
				bytes.Replace(cold, []byte(`"phase":"initializing"`), []byte(`"phase":"ready"`), 1),
				bytes.Replace(cold, []byte(`"Status":"running"`), []byte(`"Status":"succeeded"`), 1),
			} {
				if bytes.Equal(bad, cold) {
					t.Fatal("mutation fixture did not change bytes")
				}
				if got, e := observeFolderMainPreparation(bad); e == nil || got.Schema != 0 {
					t.Fatal("noncanonical/ambiguous preparation qualified", e)
				}
			}
			if tc.attachFixture {
				// Supply exact companion only for the cold mismatch-in-phase test.
				// This is not a product write or admitted media publication.
				s, e := CreatePrivateFileStorage(media)
				if e != nil {
					t.Fatal(e)
				}
				privateTestCommit(t, s, fb.ImageIdentity{}, frame)
				if e = s.Close(); e != nil {
					t.Fatal(e)
				}
				imageBefore := privateTestBytes(t, filepath.Join(media, "index.json"))
				next, e := observeFolderMainPreparation(privateTestBytes(t, statePath))
				if e != nil || next.Guard.Phase != "initializing" || !bytes.Equal(imageBefore, privateTestBytes(t, filepath.Join(media, "index.json"))) {
					t.Fatal("cold exact companion promoted preparation", e)
				}
			}
			if !bytes.Equal(after, privateTestBytes(t, statePath)) {
				t.Fatal("cold/legacy refusal touched the persisted state")
			}
			ls, e := os.ReadDir(dir)
			if e != nil {
				t.Fatal(e)
			}
			for _, n := range ls {
				if strings.HasPrefix(n.Name(), ".identity-") || strings.HasPrefix(n.Name(), ".state-") {
					t.Fatal("unexplained native staging file")
				}
			}
			check, e := json.Marshal(reopened)
			if e != nil || !bytes.Equal(check, after) {
				t.Fatal("reopened outer not canonical", e)
			}
		})
	}
}
