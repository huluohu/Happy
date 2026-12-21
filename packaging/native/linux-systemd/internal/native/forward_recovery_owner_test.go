package native

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestRecoveryStageOwnerTransferRecognizesOnlyUntouchedCustodiedBytes(t *testing.T) {
	owner := Owner{Name: "happy", UID: 1001, GID: 1002}
	roots := []TreeEntry{
		{Name: "", Kind: "directory", Mode: 0700, Device: 4, Inode: 5},
		{Name: "nested", Kind: "directory", Mode: 0700, Device: 4, Inode: 6},
		{Name: "nested/state", Kind: "file", Mode: 0600, Device: 4, Inode: 7, Size: 8, SHA256: strings.Repeat("5", 64)},
	}
	hash := sha256.New()
	if err := writeEntries(hash, roots); err != nil {
		t.Fatal(err)
	}
	pin := hex.EncodeToString(hash.Sum(nil))
	inv := TreeInventory{Entries: slices.Clone(roots), Bytes: 8, EntryCount: 3}
	if done, err := verifyRecoveryStageOwnerTransfer(inv, owner, pin); err != nil || done {
		t.Fatalf("untouched root-private stage: completed=%t %v", done, err)
	}
	inv.Entries[2].UID = owner.UID
	inv.Entries[2].GID = owner.GID
	if done, err := verifyRecoveryStageOwnerTransfer(inv, owner, pin); err != nil || done {
		t.Fatalf("interrupted owner transfer cannot resume: completed=%t %v", done, err)
	}
	if inv.Entries[2].UID != owner.UID || inv.Entries[2].GID != owner.GID {
		t.Fatal("verification must not mutate the observed inventory")
	}
	for i := 0; i < 2; i++ {
		inv.Entries[i].UID = owner.UID
		inv.Entries[i].GID = owner.GID
	}
	if done, err := verifyRecoveryStageOwnerTransfer(inv, owner, pin); err != nil || !done {
		t.Fatalf("custodied stage verified after owner transfer: completed=%t %v", done, err)
	}
	for _, mutate := range []func(*TreeEntry){
		func(v *TreeEntry) { v.UID = owner.GID },
		func(v *TreeEntry) { v.GID = 0 },
		func(v *TreeEntry) { v.Inode++ },
		func(v *TreeEntry) { v.SHA256 = strings.Repeat("6", 64) },
		func(v *TreeEntry) { v.Mode = 0640 },
		func(v *TreeEntry) { v.Device++ },
	} {
		bad := inv
		bad.Entries = slices.Clone(inv.Entries)
		mutate(&bad.Entries[2])
		if done, err := verifyRecoveryStageOwnerTransfer(bad, owner, pin); err == nil || done {
			t.Fatalf("changed object or content counted as an owner-only transition: completed=%t %v", done, err)
		}
	}
}

func TestRecoveryStageTransferResumesAfterChildAndMovesRootLast(t *testing.T) {
	owned := Owner{Name: "happy", UID: 1001, GID: 1002}
	prev := []TreeEntry{
		{Name: "", Kind: "directory", Mode: 0700, Device: 4, Inode: 5},
		{Name: "nested", Kind: "directory", Mode: 0700, Device: 4, Inode: 6},
		{Name: "nested/state", Kind: "file", Mode: 0600, Device: 4, Inode: 7, Size: 8, SHA256: strings.Repeat("5", 64)},
	}
	h := sha256.New()
	if err := writeEntries(h, prev); err != nil {
		t.Fatal(err)
	}
	pin := hex.EncodeToString(h.Sum(nil))
	snapshot := func() (TreeInventory, error) {
		return TreeInventory{Entries: slices.Clone(prev), Bytes: 8, EntryCount: 3}, nil
	}
	var order []string
	fail := true
	convert := func(want TreeEntry) error {
		if fail && want.Name == "nested" {
			return errors.New("simulated interrupted transfer")
		}
		for i := range prev {
			if prev[i] == want {
				prev[i].UID, prev[i].GID = owned.UID, owned.GID
				order = append(order, want.Name)
				return nil
			}
		}
		return errors.New("wrong object passed to owner transfer")
	}
	if _, err := transferRecoveryStageOwners(context.Background(), owned, pin, snapshot, convert); !errors.Is(err, ErrChangesApplied) {
		t.Fatalf("expected an observed incomplete isolated stage: %v", err)
	}
	if !slices.Equal(order, []string{"nested/state"}) || prev[0].UID != 0 {
		t.Fatalf("incomplete transfer changed root or unknown object: %v", order)
	}
	fail = false
	got, err := transferRecoveryStageOwners(context.Background(), owned, pin, snapshot, convert)
	if err != nil || !slices.Equal(order, []string{"nested/state", "nested", ""}) {
		t.Fatalf("retry did not resume children-first: %v %v", order, err)
	}
	if all, err := verifyRecoveryStageOwnerTransfer(got, owned, pin); err != nil || !all {
		t.Fatalf("missing finished verification: %t %v", all, err)
	}
}
