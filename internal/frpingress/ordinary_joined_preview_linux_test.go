//go:build linux && happy_managed_stcp_owner

package frpingress

import (
	"context"
	"crypto/sha256"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// Exercise the public owner operation and both ends of its private pipe.
// Only the authenticated control registry and stream endpoints are fixtures.
func TestManagedOwnerRetirementPinsOriginalPairAtPreview(t *testing.T) {
	for _, change := range []string{"unchanged", "cancel-before-confirm", "disconnect-after-dispatch", "revoked-during-drain", "control-A", "control-B", "stream-B", "expired", "replaced-preview"} {
		t.Run(change, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			policy, err := os.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer policy.Close()
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			a, b := ordinaryService{1}, ordinaryService{2}
			hash := sha256.Sum256([]byte("happy:frp:owner:v1\x00alice\x00epoch"))
			s := ordinaryScope{owner: hash, boot: [32]byte{8}, uid: os.Geteuid()}
			p := ordinaryProfile{owner: hash, manifest: [32]byte{3}, helper: [32]byte{4}, services: []ordinaryService{a, b}}
			if err = initOrdinary(root, p); err != nil {
				t.Fatal(err)
			}
			m, err := openOrdinary(ctx, root, p, s)
			if err != nil {
				t.Fatal(err)
			}
			defer m.close(ctx)
			rows := []ordinaryAuthorityRoute{{[32]byte{1}, a, [32]byte{2}}, {[32]byte{3}, b, [32]byte{4}}}
			roster, err := ordinaryAuthorityRoutesSeal(rows)
			if err != nil {
				t.Fatal(err)
			}
			pins := ordinaryAuthorityPins{s, [32]byte{11}, p.manifest, p.helper, roster}
			var replaced atomic.Uint32
			auth, err := newOrdinaryAuthority(m, pins, pins, rows, func(c *ordinaryControlEvidence) bool {
				return c.live == ctx && uint32(c.generation[0]) != replaced.Load()
			})
			if err != nil {
				t.Fatal(err)
			}
			var admit [2]func(net.Conn) *ordinaryLease
			for i, row := range rows {
				admit[i], err = auth.bind(row.route, &ordinaryControlEvidence{row.principal, row.route, ctx})
				if err != nil {
					t.Fatal(err)
				}
			}
			join := func(i int) (*ordinaryLease, net.Conn, net.Conn) {
				front, client := net.Pipe()
				work, peer := net.Pipe()
				t.Cleanup(func() { front.Close(); client.Close(); work.Close(); peer.Close() })
				end, _ := ctx.Deadline()
				client.SetDeadline(end)
				peer.SetDeadline(end)
				lease := admit[i](front)
				if lease == nil || lease.startWork(work, func() error { return nil }) != nil || !lease.confirmStarted() {
					t.Fatal("missing joined work")
				}
				go io.Copy(work, front)
				go io.Copy(front, work)
				return lease, client, peer
			}
			check := func(client, peer net.Conn, payload string) {
				t.Helper()
				send := func(out, in net.Conn, want string) {
					t.Helper()
					write := make(chan error, 1)
					go func() {
						n, err := io.WriteString(out, want)
						if err == nil && n != len(want) {
							err = io.ErrShortWrite
						}
						write <- err
					}()
					got := make([]byte, len(want))
					if _, err := io.ReadFull(in, got); err != nil || string(got) != want {
						t.Fatalf("payload %q: got %q, err=%v", want, got, err)
					}
					if err := <-write; err != nil {
						t.Fatal(err)
					}
				}
				send(client, peer, payload)
				send(peer, client, "reply:"+payload)
			}
			pipe := func() (*os.File, *os.File) {
				r, w, e := os.Pipe()
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { r.Close(); w.Close() })
				return r, w
			}
			in, parentWrite := pipe()
			parentRead, out := pipe()
			req := [32]byte{99}
			var revoked atomic.Bool
			live := func() bool { return ctx.Err() == nil && !revoked.Load() }
			run := &OwnerManagedFRPRun{owner: ctx, live: live, scope: s, service: a, version: 1, request: req,
				in: parentWrite, out: parentRead, done: make(chan struct{})}
			owner := &ManagedSTCPOwner{ctx: ctx, profile: p, approval: OwnerManagedFRPApproval{Policy: policy, Digest: roster}, run: run, session: "session", version: 1,
				target: "files", other: "media", targetID: a, port: 18001, request: req}
			post, disconnect := context.WithCancel(ctx)
			defer disconnect()
			call := func(token string) ManagedSTCPResult {
				return owner.Control(post, "alice", "epoch", "session", "retire", token, token != "", live)
			}
			done := make(chan error, 1)
			go func() {
				e := serveManagedReviewPipe(ctx, m, s, a, 1, req, in, out)
				out.Close()
				done <- e
			}()
			defer func() {
				if run.used {
					return
				}
				parentWrite.Close()
				<-done
			}()
			la, ca, pa := join(0)
			defer la.finish()
			if call("").Status != "refused" || owner.used || run.used {
				t.Fatal("missing sibling consumed or granted retirement")
			}
			lb, cb, pb := join(1)
			defer lb.finish()
			check(ca, pa, "A-before")
			check(cb, pb, "B-before")
			preview := call("")
			if preview.Status != "preview" || preview.Preview == "" {
				t.Fatal("joined pair should be reviewable")
			}
			switch change {
			case "cancel-before-confirm":
				disconnect()
			case "control-A":
				replaced.Store(1)
			case "control-B":
				replaced.Store(3)
			case "stream-B":
				lb.finish()
				lb, cb, pb = join(1)
				defer lb.finish()
			case "expired":
				owner.expires = time.Now().Add(-time.Second)
			case "replaced-preview":
				if call("").Status != "preview" {
					t.Fatal("new review unavailable")
				}
			}
			if change != "unchanged" && change != "disconnect-after-dispatch" && change != "revoked-during-drain" {
				result := call(preview.Preview)
				if result.Status != "refused" && result.Status != "unconfirmed" {
					t.Fatal("changed scope acknowledged")
				}
				if run.used && <-done == nil {
					t.Fatal("changed scope retired")
				}
				check(ca, pa, "A-after-refusal")
				check(cb, pb, "B-after-refusal")
				if _, ok := m.historical(hash, a, req); ok || !ordinaryPendingAbsent(root) {
					t.Fatal("changed scope touched ledger")
				}
				return
			}
			response := make(chan ManagedSTCPResult, 1)
			go func() { response <- call(preview.Preview) }()
			for _, endpoint := range []net.Conn{ca, pa} {
				if _, e := endpoint.Read(make([]byte, 1)); e != io.EOF {
					t.Fatalf("original A not closed: %v", e)
				}
			}
			// EOF on both A ends proves the helper received the full command.
			// Holding the original join open keeps the receipt unavailable until
			// after the POST is gone. No sleeps or replay are needed.
			if change == "disconnect-after-dispatch" || change == "revoked-during-drain" {
				if change == "revoked-during-drain" {
					revoked.Store(true)
				}
				disconnect()
			}
			check(cb, pb, "B-draining")
			la.finish()
			result := <-response
			if change == "revoked-during-drain" {
				<-done
				if result.Status != "unconfirmed" || owner.confirmed != nil {
					t.Fatal("receipt retained after revocation")
				}
				if denied := owner.View(ctx, "alice", "epoch", "session", live); denied.Status != "refused" || denied.Receipt != nil {
					t.Fatal("receipt returned after revocation")
				}
				return
			}
			if result.Status != "retired" || result.Version != 2 || <-done != nil {
				t.Fatalf("missing durable drain receipt: %s", result.Status)
			}
			// The completed owner action must fence even the registered A
			// connector. Exchanging bytes on both the original B and a new
			// B rules out a global admission shutdown or silent redial.
			check(cb, pb, "B-after-receipt")
			frontA, visitorA := net.Pipe()
			defer frontA.Close()
			defer visitorA.Close()
			if unexpected := admit[0](frontA); unexpected != nil {
				unexpected.finish()
				t.Fatal("retired A accepted a new visitor on its original control")
			}
			extra, freshClient, freshPeer := join(1)
			check(freshClient, freshPeer, "B-fresh")
			extra.finish()
			check(cb, pb, "B-original-after-fresh")
			view := func(session string) ManagedSTCPResult {
				return owner.View(ctx, "alice", "epoch", session, live)
			}
			got := view("session")
			if got.Status != "recorded" || got.Receipt == nil || *got.Receipt != result {
				t.Fatal("matching owner lost exact receipt")
			}
			got.Receipt.Version++
			if next := view("session"); next.Receipt == nil || *next.Receipt != result {
				t.Fatal("receipt caller mutated server state")
			}
			if next := view("other"); next.Status != "refused" || next.Receipt != nil {
				t.Fatal("receipt crossed session")
			}
			for _, change := range []string{"run", "request", "version", "pair", "lost"} {
				copy := *owner.confirmed
				saved := owner.confirmed
				owner.confirmed = &copy
				switch change {
				case "run":
					copy.run = &OwnerManagedFRPRun{}
				case "request":
					copy.request[0]++
				case "version":
					copy.result.Version++
				case "pair":
					copy.result.OtherService = "replacement"
				case "lost":
					owner.confirmed = nil
				}
				if next := view("session"); next.Status != "recorded" || next.Receipt != nil {
					t.Fatal("ledger manufactured a receipt", change)
				}
				owner.confirmed = saved
			}
			owner.run = nil
			if next := view("session"); next.Status != "resume" || next.Receipt != nil {
				t.Fatal("historical receipt survived restart")
			}
			check(cb, pb, "B-after-readback")
		})
	}
}

func TestManagedOwnerLostPreviewPipeDisablesThisRunOnly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	hash := sha256.Sum256([]byte("happy:frp:owner:v1\x00alice\x00epoch"))
	s := ordinaryScope{owner: hash, boot: [32]byte{8}, uid: os.Geteuid()}
	in, parentWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	defer parentWrite.Close()
	parentRead, out, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer parentRead.Close()
	out.Close() // A lost private reply, not an owner request to stop the helper.
	req := [32]byte{99}
	live := func() bool { return ctx.Err() == nil }
	run := &OwnerManagedFRPRun{owner: ctx, live: live, scope: s, service: ordinaryService{1},
		version: 1, request: req, in: parentWrite, out: parentRead, done: make(chan struct{})}
	owner := &ManagedSTCPOwner{ctx: ctx, profile: ordinaryProfile{owner: hash}, run: run, session: "s",
		version: 1, target: "files", other: "media", port: 18001, request: req, cancel: cancel}
	for range 2 {
		if owner.Control(ctx, "alice", "epoch", "s", "retire", "", false, live).Status != "refused" {
			t.Fatal("lost reply approved")
		}
		if v := owner.View(ctx, "alice", "epoch", "s", live); v.Status != "unconfirmed" {
			t.Fatalf("action channel still offered: %v", v.Status)
		}
	}
	if _, err := parentRead.Stat(); err == nil {
		t.Fatal("receipt pipe left open")
	}
	end, _ := ctx.Deadline()
	in.SetReadDeadline(end)
	raw, err := io.ReadAll(io.LimitReader(in, 65))
	if err != nil || len(raw) != 32 || !live() || owner.used {
		t.Fatal("preview replayed, pipe not closed, or run affected")
	}
}
