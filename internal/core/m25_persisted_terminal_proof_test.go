//go:build happy_m25_native_proof

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestM25NativePersistedTerminalProof(t *testing.T) {
	for _, tc := range []struct {
		name, stopAt string
		ordinal      int
		ready, media bool
	}{
		{"durable terminal", "", 0, true, true},
		{"prepare uncertain does not create", "state.after-rename", 1, false, false},
		{"prepared with media cannot promote", "state.before-rename", 2, false, true},
		{"terminal replacement remains uncertain to caller", "state.after-rename", 2, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, p := fileInitializationGateway(t)
			g.mu.Lock()
			auth := g.fileInitializationAuthorityLocked(p)
			g.mu.Unlock()
			if auth != nil {
				t.Fatal(auth)
			}
			g.Close()
			dir := filepath.Dir(g.path)
			old := privateTestBytes(t, g.path)
			c, e := OpenLocalIdentity(g.path, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			b := initialFolderGuardBinding{p.Actor, p.IdentityEpoch, folderNativeID, "mi-" + strings.Repeat("5", 32)}
			frame := []byte(fmt.Sprintf(`{"schema":3,"binding":{"ownerId":%q,"ownerEpoch":%q,"storeId":%q,"mediaIncarnation":%q},"generation":1,"catalogVersion":0,"current":{"files":[],"stages":[],"intents":[],"receipts":[]},"namespace":{"root":{"id":"root","revision":1},"folders":[],"placements":[]}}`, b.OwnerID, b.Epoch, b.StoreID, b.Incarnation))
			sum := sha256.Sum256(frame)
			digest := hex.EncodeToString(sum[:])
			admitted := time.Now().UTC()
			plan := initialFolderGuardPlan{initialFolderPurpose, initialFolderGuardFormat, b, NewID(), NewID(), c.g.state.Version, c.g.state.Identity.Version(), p.AuthVersion, admitted.Add(-time.Second), admitted.Add(time.Minute), digest}
			mediaPath := filepath.Join(dir, privateFileRootName)
			calls := 0
			stop := errors.New("owned terminal native stop")
			c.fault = func(checkpoint string) error {
				if tc.stopAt == checkpoint {
					calls++
					if calls == tc.ordinal {
						return stop
					}
				}
				return nil
			}
			ctx := context.Background()
			wrong := append(bytes.Clone(frame), '\n')
			if e = commitFolderMainTerminalProof(ctx, c, plan, admitted, wrong); e == nil || !bytes.Equal(old, privateTestBytes(t, g.path)) {
				t.Fatal("mismatched preadmission frame wrote state")
			}
			if _, e := os.Lstat(mediaPath); !os.IsNotExist(e) {
				t.Fatal("mismatched preadmission frame created companion")
			}
			e = commitFolderMainTerminalProof(ctx, c, plan, admitted, frame)
			if tc.stopAt == "" && e != nil || tc.stopAt != "" && (!errors.Is(e, stop) || calls != tc.ordinal) {
				t.Fatalf("native uncertainty incorrectly reported: %v", e)
			}
			state := privateTestBytes(t, g.path)
			if e = commitFolderMainTerminalProof(ctx, c, plan, admitted, frame); e == nil || !bytes.Equal(state, privateTestBytes(t, g.path)) {
				t.Fatal("main transaction replayed")
			}
			c.Close()
			root, e := openLocalPrivateInputRoot(dir)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()
			var mediaBefore []byte
			if tc.media {
				mediaBefore = privateTestBytes(t, filepath.Join(mediaPath, "index.json"))
				if !bytes.Equal(mediaBefore, frame) {
					t.Fatal("companion not exact canonical bytes")
				}
			} else if _, e := os.Lstat(mediaPath); !os.IsNotExist(e) {
				t.Fatal("uncertain preparation created companion")
			}
			got, e := observeFolderTerminalProof(ctx, root)
			if tc.ready {
				stamp, stampErr := time.Parse(folderCompletionStamp, got.Finished)
				if e != nil || stampErr != nil || !stamp.After(admitted) || got.Status != "succeeded" ||
					got.Fingerprint != digest || got.Plan != plan.PlanID || got.Job != plan.JobID || len(got.Predecessor) != 64 {
					t.Fatalf("fresh cold terminal pair failed: %v", e)
				}
			} else {
				prep, err := observeFolderMainPreparation(state)
				if e == nil || got != (folderTerminalReceiptProof{}) || err != nil || prep.Guard.Phase != "initializing" || !bytes.Equal(prep.Base, old) {
					t.Fatalf("incomplete main promoted with media=%v: %v", tc.media, e)
				}
			}
			if _, e = load(g.path); e == nil {
				t.Fatal("old state reader accepted proposed fixture schema")
			}
			if _, e = localDecodeState(state); e == nil || !bytes.Equal(state, privateTestBytes(t, g.path)) {
				t.Fatal("old or cold reader changed native main")
			}
			if tc.media && !bytes.Equal(mediaBefore, privateTestBytes(t, filepath.Join(mediaPath, "index.json"))) {
				t.Fatal("cold reader changed native media")
			}
		})
	}
}
