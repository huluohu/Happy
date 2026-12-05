package acmeissuer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"testing"
)

type approvedScopeAuthority struct {
	expectedLeaf string
	complete     bool
}

func (a *approvedScopeAuthority) Check(_ context.Context, scope scopeCarrier) error {
	v := reflect.ValueOf(scope)
	// On the baseline this is merely the old session-current approval, which
	// cannot inspect any of the missing operation fields. Record this gap.
	fields := []string{"Purpose", "ID", "Names", "DirectoryURL", "Address", "AccountSPKI", "LeafSPKI", "PreviousFingerprint", "Binding"}
	for _, field := range fields {
		if !v.FieldByName(field).IsValid() {
			a.complete = false
			return nil
		}
	}
	a.complete = true
	if v.FieldByName("Purpose").String() != "issue" || v.FieldByName("ID").String() != "approved-id" || v.FieldByName("LeafSPKI").String() != a.expectedLeaf {
		return ErrDenied
	}
	names := v.FieldByName("Names").Interface().([]string)
	if !reflect.DeepEqual(names, []string{"owned.test"}) {
		return ErrDenied
	}
	return nil
}
func TestApprovedScopeIsAvailableBeforeAnyAccountOrOrderEffect(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	j := &memoryJournal{}
	leaf := key(t)
	spki, _ := publicKey(leaf)
	h := sha256.Sum256(spki)
	a := &approvedScopeAuthority{expectedLeaf: hex.EncodeToString(h[:])}
	o := options(t, f, b, &allowAuthority{}, j)
	o.Authority = a
	c, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	request := Request{ID: "approved-id", Binding: Binding{"owner", "session", 1}, Names: []string{"owned.test"}, LeafKey: key(t)} // NOT the approved leaf
	_, e = c.Issue(context.Background(), request)
	if !a.complete || e == nil || f.posts != 0 {
		t.Fatalf("incomplete or substituted scope reached issuer: complete=%v err=%v posts=%d", a.complete, e, f.posts)
	}
	request.ID = "approved-id" // separate controller because operation IDs are single-use
	b2 := NewBroker()
	f2 := fixture(t, b2)
	o = options(t, f2, b2, &allowAuthority{}, &memoryJournal{})
	o.Authority = a
	c2, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	defer c2.Close()
	request.LeafKey = leaf
	if _, e = c2.Issue(context.Background(), request); e != nil || !a.complete || f2.orders != 1 {
		t.Fatalf("valid approved scope failed %v", e)
	}
}

func TestCallerSignerMutationCannotChangeApprovedCSR(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	a, j := &allowAuthority{}, &memoryJournal{}
	o := options(t, f, b, a, j)
	leaf, replacement := key(t), key(t)
	changed := false
	a.inspect = func(Intent) bool {
		if !changed {
			*leaf = *replacement
			changed = true
		}
		return true
	}
	c, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	_, e = c.Issue(context.Background(), Request{ID: "owned-mutation", Binding: Binding{"owner", "session", 1}, Names: []string{"owned.test"}, LeafKey: leaf})
	if e == nil || f.finalizePosts != 0 {
		t.Fatalf("caller pointer mutation submitted unauthorized CSR: %v finalize=%d", e, f.finalizePosts)
	}
}
