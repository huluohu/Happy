package core

import (
	"strings"
	"testing"

	fb "happy.local/happy/internal/filebrowser"
)

func TestFolderObservationFollowsEnrolledGrant(t *testing.T) {
	owner, epoch := strings.Repeat("a", 64), strings.Repeat("b", 64)
	a := enrolledFolderAccess{
		principal: Principal{Actor: owner, IdentityEpoch: epoch},
		binding: ownedFolderRegistration{FolderBinding: fb.FolderBinding{
			Store: "fs-" + strings.Repeat("c", 32), Owner: owner, Epoch: epoch,
		}},
		version: 2, session: strings.Repeat("d", 64),
	}
	id := a.FolderObservation()
	if len(id) != 64 || a.FolderObservation() != id {
		t.Fatal("listings in one grant need stable observations")
	}
	for _, change := range []func(*enrolledFolderAccess){
		func(x *enrolledFolderAccess) { x.session = "" },
		func(x *enrolledFolderAccess) { x.session = strings.Repeat("e", 64) },
		func(x *enrolledFolderAccess) { x.version++ },
		func(x *enrolledFolderAccess) { x.principal.Actor = epoch },
		func(x *enrolledFolderAccess) { x.principal.IdentityEpoch = owner },
		func(x *enrolledFolderAccess) { x.binding.Store = "fs-" + strings.Repeat("d", 32) },
		func(x *enrolledFolderAccess) { x.binding.MediaRoot = "/other" },
	} {
		x := a
		change(&x)
		if x.FolderObservation() == id {
			t.Error("observation outlived its original registration or authority")
		}
	}
}
