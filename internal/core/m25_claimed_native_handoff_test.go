//go:build happy_m25_native_proof

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

func commitClaimedFolderFlightProof(ctx context.Context, c *LocalIdentity, actor Principal, review *initialFolderOwnerReview, confirmation string, supplied initialFolderOwnerAdmission) error {
	return commitClaimedFolderFlightObservedProof(ctx, c, actor, review, confirmation, supplied, nil)
}

func commitClaimedFolderFlightObservedProof(ctx context.Context, c *LocalIdentity, actor Principal, review *initialFolderOwnerReview, confirmation string, supplied initialFolderOwnerAdmission, committed func([32]byte, [32]byte, folderTerminalReceiptProof)) error {

	g := c.g
	g.mu.Lock()
	defer g.mu.Unlock()
	refuse := func() error { return fail("files_conflict") }
	flight := g.freshFolderFlight
	if flight == nil || flight.started || flight.review != review || review == nil || confirmation != flight.result.ReviewDigest ||
		supplied != flight.result || !sameAccountPrincipal(review.holder, actor) {
		return refuse()
	}
	a := flight.result
	p, j := a.Plan.initialFolderGuardPlan, a.Job.initialFolderGuardJob
	if err := g.freshFolderReadyForReviewLocked(actor, p.StateVersion); err != nil {
		return err
	}
	if err := c.checkLocked(); err != nil {
		return err
	}
	subject, err := g.freshFolderSubjectLocked(actor)
	if err != nil || subject != a.Plan.Subject || subject != sha256.Sum256(c.source) ||
		!a.Plan.Acknowledgement.complete() || a.Plan.ReviewDigest != confirmation || a.Job.ReviewDigest != confirmation ||
		hashInitialFolderOwnerReview(p, a.Plan.Acknowledgement, subject) != confirmation {
		return refuse()
	}
	guard, err := deriveInitialFolderGuard(*g.state.Identity, g.state.Version, p, []initialFolderGuardJob{j}, j.AdmittedAt)
	if err != nil || guard.Phase != "initializing" {
		return refuse()
	}
	prepare, err := json.Marshal(folderMainPrepareProof{folderMainProofSchema, c.source, p, j, guard, &folderMainConsentProof{a.Plan.Acknowledgement, confirmation, subject}})
	if err != nil {
		return refuse()
	}
	defer clear(prepare)
	b := p.Binding
	frame, err := fb.InitialBoundNativeProofBytes(b.OwnerID, b.Epoch, b.StoreID, b.Incarnation)
	if err != nil {
		return refuse()
	}
	claim := func() error {
		// This is deliberately last: fallible native read and both exact
		// encodes/reserves occur before refreshing auth and the deadline.
		now := g.now().UTC()
		if !now.Before(flight.expires) || !now.Before(c.expires) || ctx.Err() != nil ||
			g.fileInitializationAuthorityLocked(actor) != nil || g.freshFolderFlight != flight || flight.started ||
			!sameAccountPrincipal(review.holder, actor) || g.state.Identity.Version() != p.BookVersion ||
			g.state.Version != p.StateVersion {
			return refuse()
		}
		flight.started = true
		return nil
	}
	err = commitPreparedFolderTerminalObservedLocked(ctx, c, p, j.AdmittedAt, frame, prepare, claim, committed)
	if flight.started {
		// Never allow the ordinary incumbent RAM snapshot to issue a later
		// operation against the tagged proof bytes just written.
		g.state.WriteBlocked = true
	}
	return err
}

func TestM25ClaimedOwnerNativeFlight(t *testing.T) {
	for _, tc := range []string{"exact terminal", "session revoked", "substituted job", "copied active review", "uncertain prepare"} {
		t.Run(tc, func(t *testing.T) {
			prior, _ := fileInitializationGateway(t)
			prior.Close()
			c, e := OpenLocalIdentity(prior.path, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			g := c.g
			p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "bound native current gateway")
			if e != nil {
				t.Fatal(e)
			}
			ack := initialFolderOwnerAcknowledgement{true, true, true}
			rev, d, e := g.previewFreshFolderAdmission(p, g.state.Version, ack)
			if e != nil {
				t.Fatal(e)
			}
			admitted, e := g.admitFreshFolderInMemory(p, rev, d)
			if e != nil {
				t.Fatal(e)
			}
			original := admitted
			base := privateTestBytes(t, g.path)
			realReview := rev
			sentinel := errors.New("owned prepare uncertain")
			switch tc {
			case "session revoked":
				g.RevokeAccountSession(p)
			case "substituted job":
				admitted.Job.ReviewDigest = "not original"
			case "copied active review":
				cp := *rev
				rev = &cp
			case "uncertain prepare":
				c.fault = func(stage string) error {
					if stage == "state.after-rename" {
						return sentinel
					}
					return nil
				}
			}
			ctx := context.Background()
			e = commitClaimedFolderFlightProof(ctx, c, p, rev, d, admitted)
			after := privateTestBytes(t, g.path)
			if tc == "exact terminal" {
				got, readErr := observeFolderTerminalProof(ctx, c.root)
				var terminal folderMainTerminalProof
				if e != nil || readErr != nil || json.Unmarshal(after, &terminal) != nil || got.Job != original.Job.ID {
					t.Fatal("exact held terminal failed", e, readErr)
				}
				prep, readErr := observeFolderMainPreparation(terminal.Prepare)
				if readErr != nil || prep.Job != original.Job.initialFolderGuardJob || prep.Plan != original.Plan.initialFolderGuardPlan ||
					prep.Consent == nil || prep.Consent.ReviewDigest != d || prep.Consent.Acknowledgement != ack {
					t.Fatal("terminal did not bind original enrolled job and consent")
				}
			} else if tc == "uncertain prepare" {
				prep, readErr := observeFolderMainPreparation(after)
				if !errors.Is(e, sentinel) || readErr != nil || prep.Job != original.Job.initialFolderGuardJob || prep.Consent == nil || prep.Consent.ReviewDigest != d {
					t.Fatal("original distinct uncertain admission was not retained")
				}
				when := time.Now().Add(3 * time.Minute)
				g.mu.Lock()
				g.pruneFreshFolderReviewsLocked(when)
				if g.freshFolderFlight != original.flight || !original.flight.started {
					t.Error("expired uncertain flight reclaimed")
				}
				g.mu.Unlock()
			} else if e == nil || !bytes.Equal(base, after) {
				t.Fatal("substituted/stale authority reached native writer")
			}
			if tc != "exact terminal" {
				if _, e = os.Lstat(fileInitRoot(g)); !os.IsNotExist(e) {
					t.Fatal("refused or uncertain prepare created media")
				}
			}
			if tc == "exact terminal" || tc == "uncertain prepare" {
				if e = commitClaimedFolderFlightProof(ctx, c, p, realReview, d, original); e == nil || !bytes.Equal(after, privateTestBytes(t, g.path)) {
					t.Fatal("durable/uncertain authority replayed")
				}
			}
		})
	}
}
