package server

import (
	"strings"
	"testing"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
)

func TestOfficial115ImportTarget(t *testing.T) {
	s := &Server{stampKey: [32]byte{1}}
	p := core.Principal{Actor: "owner", Session: "session", IdentityEpoch: "epoch", AuthVersion: 1}
	source := official115Selection{Folder: "21", ReadRevision: strings.Repeat("a", 64), Selected: cloudstorage.Entry{ID: "32", Kind: cloudstorage.KindBinary, Name: "one", Version: strings.Repeat("b", 40) + ":44", Bytes: 1}}
	scope := core.MountedFolderMediaReviewScope{Store: "original", Session: p.Session, Epoch: p.IdentityEpoch, IdentityVersion: p.AuthVersion, MountID: 123, Inode: 456, DeviceMajor: 8, DeviceMinor: 2}
	listing := fb.FolderListing{Version: 3, Generation: 5, Current: fb.FolderRecord{ID: "root", Name: "library", Revision: 2}}
	library, target := s.official115Target(p, source, strings.Repeat("c", 64), scope, listing)
	if len(library) != 64 || len(target) != 64 || library == target {
		t.Fatal("invalid comparisons")
	}
	for _, name := range []string{"unchanged", "registration", "child", "directory-revision", "session", "identity", "folder", "lease", "id", "name", "length", "version", "mount", "inode", "device", "store", "ordinary", "namespace", "generation", "restart"} {
		t.Run(name, func(t *testing.T) {
			server := &Server{stampKey: s.stampKey}
			owner, row, media, view := p, source, scope, listing
			registration := strings.Repeat("c", 64)
			switch name {
			case "registration":
				registration = strings.Repeat("d", 64)
			case "child":
				view.Current = fb.FolderRecord{ID: "d-" + strings.Repeat("c", 32), Parent: "root", Name: "child", Revision: 1}
			case "directory-revision":
				view.Current.Revision++
			case "session":
				owner.Session = "other"
			case "identity":
				owner.AuthVersion++
			case "folder":
				row.Folder = "22"
			case "lease":
				row.ReadRevision = strings.Repeat("c", 64)
			case "id":
				row.Selected.ID = "33"
			case "name":
				row.Selected.Name = "two"
			case "length":
				row.Selected.Bytes++
			case "version":
				row.Selected.Version = strings.Repeat("d", 40) + ":44"
			case "mount":
				media.MountID++
			case "inode":
				media.Inode++
			case "device":
				media.DeviceMinor++
			case "store":
				media.Store = "other"
			case "ordinary":
				media = core.MountedFolderMediaReviewScope{}
			case "namespace":
				view.Version++
			case "generation":
				view.Generation++
			case "restart":
				server.stampKey[0]++
			}
			gotLibrary, gotTarget := server.official115Target(owner, row, registration, media, view)
			sameLibrary := name == "unchanged" || name == "child" || name == "directory-revision"
			if (gotLibrary == library) != sameLibrary || (gotTarget == target) != (name == "unchanged") {
				t.Fatal("wrong selection binding")
			}
		})
	}
}
