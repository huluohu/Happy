//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func actorFixture(t *testing.T, path string, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func TestExplicitQNAPActorBindsLiveKernelIdentityAndInnerReview(t *testing.T) {
	uid, gid := os.Geteuid(), os.Getegid()
	if err := liveCustody(uid, gid); err != nil {
		t.Skipf("positive fixture requires existing nonroot NNP identity: %v", err)
	}
	private := filepath.Join(t.TempDir(), "pins")
	if err := os.Mkdir(private, 0700); err != nil {
		t.Fatal(err)
	}
	actor, approval := filepath.Join(private, "actor.json"), filepath.Join(private, "review.json")
	p := plan{Format: reviewFormat, Identity: review{Format: rootsFormat, UID: uid, GID: gid}}
	reviewPin := actorFixture(t, approval, p)
	cfg := approvedPackageActor{Format: packageActorFormat, UID: uid, GID: gid, ReviewSHA: reviewPin}
	actorPin := actorFixture(t, actor, cfg)
	calls := 0
	inspect := func(got plan) error {
		calls++
		if got != p {
			t.Fatal("unexpected owner review reached native preflight")
		}
		return nil
	}
	var out bytes.Buffer
	var args = []string{"--check-start-as", actor, actorPin, approval, reviewPin}
	if err := runWithReview(args, &out, inspect); err != nil || out.String() != ownerPreconditionReceipt || calls != 1 {
		t.Fatalf("explicit live actor failed to reach nested preflight: calls=%d out=%q err=%v", calls, out.String(), err)
	}
	t.Run("wrong independent review digest", func(t *testing.T) {
		out.Reset()
		bad := append([]string(nil), args...)
		bad[4] = strings.Repeat("a", 64)
		if err := runWithReview(bad, &out, inspect); err == nil || calls != 1 || out.Len() != 0 {
			t.Fatalf("unbound review reached preflight: calls=%d out=%q err=%v", calls, out.String(), err)
		}
	})
	t.Run("wrong current UID despite correct record bytes", func(t *testing.T) {
		out.Reset()
		bad := append([]string(nil), args...)
		wrong := cfg
		wrong.UID++
		bad[2] = actorFixture(t, actor, wrong)
		if err := runWithReview(bad, &out, inspect); err == nil || calls != 1 || out.Len() != 0 {
			t.Fatal("caller-supplied UID was treated as current actor")
		}
	})
	t.Run("different bound owner proof", func(t *testing.T) {
		out.Reset()
		foreign := p
		foreign.Identity.GID++
		pin := actorFixture(t, approval, foreign)
		rebound := cfg
		rebound.ReviewSHA = pin
		bad := []string{"--check-start-as", actor, actorFixture(t, actor, rebound), approval, pin}
		if err := runWithReview(bad, &out, inspect); err == nil || calls != 1 || out.Len() != 0 {
			t.Fatal("actor was accepted as a different owner in the inner review")
		}
	})
}

func TestExplicitQNAPActorRejectsUnsafeOrAmbiguousPrivateInputs(t *testing.T) {
	root := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	actor, approval := filepath.Join(root, "actor.json"), filepath.Join(root, "review.json")
	cfg := approvedPackageActor{Format: packageActorFormat, UID: os.Geteuid(), GID: os.Getegid(), ReviewSHA: strings.Repeat("a", 64)}
	pin := actorFixture(t, actor, cfg)
	for _, bad := range []string{"mode", "symlink", "duplicate", "root", "unbound"} {
		t.Run(bad, func(t *testing.T) {
			out := new(bytes.Buffer)
			_ = os.Remove(actor)
			p := actorFixture(t, actor, cfg)
			switch bad {
			case "mode":
				if err := os.Chmod(actor, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(actor, actor+".real"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(actor+".real", actor); err != nil {
					t.Fatal(err)
				}
			case "duplicate":
				raw := []byte(fmt.Sprintf("{\"format\":%q,\"uid\":0,\"uid\":%d,\"gid\":%d,\"reviewSHA256\":%q}\n", cfg.Format, cfg.UID, cfg.GID, cfg.ReviewSHA))
				if err := os.WriteFile(actor, raw, 0600); err != nil {
					t.Fatal(err)
				}
				p = fmt.Sprintf("%x", sha256.Sum256(raw))
			case "root":
				unsafe := cfg
				unsafe.UID = 0
				p = actorFixture(t, actor, unsafe)
			case "unbound":
				p = strings.Repeat("b", 64)
			}
			args := []string{"--check-start-as", actor, p, approval, cfg.ReviewSHA}
			if err := runWithReview(args, out, func(plan) error {
				t.Fatal("unsafe actor reached product inspection")
				return nil
			}); err == nil || out.Len() != 0 {
				t.Fatalf("unsafe actor accepted: %v %q (initial pin %q)", err, out, pin)
			}
		})
	}
}
