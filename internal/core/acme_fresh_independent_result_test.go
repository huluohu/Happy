package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Exercise actual encrypted native result commit, not an injected ledger stub.
func TestIndependentFreshResultACKLossAndRetirementNeverPublish(t *testing.T) {
	for _, mode := range []string{"ack-loss", "retire"} {
		t.Run(mode, func(t *testing.T) {
			r, ca, v, ledger, _ := freshRunFixture(t)
			resultOnDisk := false
			v.fault = func(point string) error {
				if point != "recovery-committed.after-directory-sync" || resultOnDisk {
					return nil
				}
				raw, e := os.ReadFile(filepath.Join(v.path, "recovery.json"))
				if e != nil {
					return e
				}
				p, _, e := v.recoveryDecrypt(raw)
				if e != nil {
					return e
				}
				defer clearACMERecovery(&p)
				if len(p.Branches[acmeIssueResultBranch(r.data.grant.origin.Intent.ID)]) == 0 {
					return nil
				}
				resultOnDisk = true
				if mode == "ack-loss" {
					return errors.New("independent committed result ACK lost")
				}
				r.retire()
				return nil
			}
			out, e := r.run(context.Background())
			if !resultOnDisk {
				t.Fatal("actual result commit boundary not reached")
			}
			if e == nil || out.Status != "" || out.Fingerprint != "" {
				t.Fatalf("uncertain/retired result published: %+v %v", out, e)
			}
			if _, e = ledger.Result(context.Background()); e == nil {
				t.Fatal("uncertain live ledger returned result")
			}
			ca.mu.Lock()
			before := ca.posts
			orders := ca.orders
			finalize := ca.finalizePosts
			ca.mu.Unlock()
			if orders != 1 || finalize != 1 {
				t.Fatalf("did not complete actual issued wire: orders=%d finalize=%d", orders, finalize)
			}
			if _, e = r.run(context.Background()); e == nil {
				t.Fatal("once-only runner replayed")
			}
			ca.mu.Lock()
			after := ca.posts
			ca.mu.Unlock()
			if after != before {
				t.Fatal("retry sent more POSTs")
			}
			r.join()
		})
	}
}
