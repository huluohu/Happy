package filebrowser

import (
	"strings"
	"testing"
)

func TestColdEnrolledFolderBindingAcceptsOnlyExactOwnerAndFormat(t *testing.T) {
	for _, profile := range []string{"", MountedFolderMediaProfile} {
		b := FolderBinding{Store: "fs-0123456789abcdef0123456789abcdef", Owner: strings.Repeat("a", 64), Epoch: strings.Repeat("b", 64), LargeMediaProfile: profile}
		raw, err := InitialFolderMedia(b)
		if err != nil {
			t.Fatal(err)
		}
		if _, e := ColdEnrolledFolderCatalog(raw, b); e != nil {
			t.Fatal(e)
		}
		wrong := b
		wrong.Epoch = strings.Repeat("c", 64)
		if _, e := ColdEnrolledFolderCatalog(raw, wrong); e == nil {
			t.Fatal("a different application epoch passed")
		}
		wrong = b
		if profile == "" {
			wrong.LargeMediaProfile = MountedFolderMediaProfile
		} else {
			wrong.LargeMediaProfile = ""
		}
		if _, e := ColdEnrolledFolderCatalog(raw, wrong); e == nil {
			t.Fatal("legacy and explicitly mounted folder formats were substituted")
		}
	}
}
