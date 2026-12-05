package core

import (
	"context"
	"testing"
)

func TestFreshClaimRetiredVaultCannotMintThroughCopiedWrapper(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		t.Run(map[bool]string{false: "close", true: "revoke"}[revoke], func(t *testing.T) {
			f, l, input, scope, source := freshGrantFixture(t)
			copied := *l
			if revoke {
				if e := f.v.Revoke(); e != nil {
					t.Fatal(e)
				}
			} else {
				f.v.Close()
			}
			if grant, e := newFreshIssueGrant(context.Background(), &copied, input, scope, source); e == nil || grant != nil {
				t.Fatal("closed authority minted grant")
			}
		})
	}
}
