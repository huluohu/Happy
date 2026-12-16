package filebrowser

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// No mutation interface exists on this fixture. Use a valid partially
// uploaded mounted stage, rather than a fabricated catalog-ready snapshot.
type originHistoryStorage struct {
	raw     []byte
	blobs   map[BlobID][]byte
	loads   int
	changed bool
	large   BlobID
	opened  []BlobID
	corrupt bool
	orphan  bool
}

func (r *originHistoryStorage) Load() (Image, error) {
	r.loads++
	raw := bytes.Clone(r.raw)
	if r.changed && r.loads >= 4 {
		raw = append(raw, ' ')
	}
	return Image{ImageIdentity{true, sha256.Sum256(raw)}, raw}, nil
}

func (r *originHistoryStorage) Scan() (Inventory, error) {
	i := Inventory{Entries: []Entry{{Name: "index.json", Kind: "file", Bytes: int64(len(r.raw))}}}
	for id, data := range r.blobs {
		i.Entries = append(i.Entries, Entry{Name: string(id), Kind: "file", Bytes: int64(len(data))})
		i.PayloadBytes += int64(len(data))
	}
	// Unrelated 32 MiB committed audio. Its content is intentionally not
	// available to the caller even though its inventory is authoritative.
	i.Entries = append(i.Entries, Entry{Name: string(r.large), Kind: "file", Bytes: MaxMountedFolderMediaBytes})
	i.PayloadBytes += MaxMountedFolderMediaBytes
	if r.orphan {
		i.Entries = append(i.Entries, Entry{Name: "unexpected", Kind: "file"})
	}
	return i, nil
}

type originHistoryReader struct{ *bytes.Reader }

func (originHistoryReader) Verify() error { return nil }
func (originHistoryReader) Close() error  { return nil }

func (r *originHistoryStorage) OpenBlob(id BlobID) (BlobReader, error) {
	r.opened = append(r.opened, id)
	b, ok := r.blobs[id]
	if !ok {
		return nil, errors.New("unknown fixture blob")
	}
	if r.corrupt {
		b = bytes.Clone(b)
		b[0] ^= 1
	}
	return originHistoryReader{bytes.NewReader(b)}, nil
}

func (*originHistoryStorage) Close() error { panic("storage lifetime belongs to caller") }

type originHistoryAccess struct {
	FolderBinding
	calls int
	deny  bool
}

func (a *originHistoryAccess) OwnerID() string                { return a.Owner }
func (a *originHistoryAccess) IdentityEpoch() string          { return a.Epoch }
func (*originHistoryAccess) IdentityVersion() uint64          { return 1 }
func (*originHistoryAccess) SessionBinding() string           { return "owned-session" }
func (*originHistoryAccess) Context() context.Context         { return context.Background() }
func (*originHistoryAccess) AdmitMutation(func() error) error { panic("unexpected mutation") }
func (*originHistoryAccess) Close()                           { panic("access lifetime belongs to caller") }
func (a *originHistoryAccess) Check() error {
	a.calls++
	if a.deny && a.calls > 1 {
		return errors.New("owner retired")
	}
	return nil
}

func TestOriginalFileInspectionPreservesUnrelatedMountedStage(t *testing.T) {
	const store = "fs-0123456789abcdef0123456789abcdef"
	const child = "d-0123456789abcdef0123456789abcdef"
	const item = "f-0123456789abcdef0123456789abcdef"
	const blob BlobID = "b-0123456789abcdef0123456789abcdef"
	b := FolderBinding{Store: store, Owner: strings.Repeat("a", 64), Epoch: strings.Repeat("b", 64), LargeMediaProfile: MountedFolderMediaProfile}
	data := []byte("the original saved file")
	hash := fmt.Sprintf("%x", sha256.Sum256(data))
	d := diskImage{1, store, 5, 0, []diskRecord{{b.Owner, b.Epoch, blob, Item{ID: item, Name: "owned.wav", Bytes: int64(len(data)), SHA256: hash, Revision: 1}}}, []diskStage{}, []diskIntent{}, []diskReceipt{}}
	ns := folderNamespace{Binding: b, Version: 3, Nodes: map[dirNodeID]dirNode{dirRoot: {Name: "root", Rev: 2}, child: {Parent: dirRoot, Name: "media", Rev: 2}}, Files: map[string]dirNodeID{item: child}}
	d.Stages = append(d.Stages, diskStage{Owner: b.Owner, Epoch: b.Epoch, Blob: BlobID("b-" + strings.Repeat("e", 32)), SessionHash: strings.Repeat("f", 64),
		Stage: Stage{ID: "s-" + strings.Repeat("e", 32), Name: "partial.wav", Bytes: MaxFileBytes + 4, Status: "uploading", ExpiresAt: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}})
	ns.MountedStage = &folderMountedStage{ID: d.Stages[0].Stage.ID, Parent: child, ApprovedSHA256: strings.Repeat("c", 64)}
	largeID := "f-" + strings.Repeat("d", 32)
	large := BlobID("b-" + strings.Repeat("d", 32))
	d.Records = append(d.Records, diskRecord{b.Owner, b.Epoch, large, Item{ID: largeID, Name: "unrelated.wav",
		Bytes: MaxMountedFolderMediaBytes, SHA256: strings.Repeat("d", 64), Revision: 1}})
	d.Generation++
	ns.Version++
	ns.Nodes[child] = dirNode{Parent: dirRoot, Name: "media", Rev: 3}
	ns.Files[largeID] = child
	wire, err := encodeFolderFrame(b, d, ns)
	if err != nil {
		t.Fatal(err)
	}
	partial := d.Stages[0].Blob
	s := &originHistoryStorage{large: large, raw: bytes.Clone(wire), blobs: map[BlobID][]byte{blob: bytes.Clone(data), partial: []byte("partial")}}
	for _, mode := range []string{"ok", "wrong-owner", "retired", "changed", "wrong-name", "wrong-parent", "mismatch", "corrupt", "orphan", "ok"} {
		s.opened, s.corrupt, s.orphan = nil, mode == "corrupt", mode == "orphan"
		s.loads, s.changed = 0, mode == "changed"
		a := &originHistoryAccess{FolderBinding: b, deny: mode == "retired"}
		if mode == "wrong-owner" {
			a.Owner = strings.Repeat("d", 64)
		}
		name := "owned.wav"
		if mode == "wrong-name" {
			name = "partial.wav"
		}
		folder := FolderRecord{ID: child, Name: "media", Parent: "root"}
		if mode == "wrong-parent" {
			folder.Parent = "other"
		}
		expected := hash
		if mode == "mismatch" {
			expected = strings.Repeat("b", 64)
		}
		got, err := InspectEnrolledFileOrigin(t.Context(), s, b, a, folder, name, expected, int64(len(data)))
		if len(s.opened) > 1 || len(s.opened) == 1 && s.opened[0] != blob {
			t.Fatal(mode, "read unrelated or repeated payload", s.opened)
		}
		wantRead := mode == "ok" || mode == "corrupt" || mode == "changed"
		if (len(s.opened) == 1) != wantRead {
			t.Fatal(mode, "unexpected payload admission", s.opened)
		}
		if mode == "ok" {
			if err != nil || len(got.Items) != 1 || got.Items[0] != d.Records[0].Item || got.Current.ID != child {
				t.Fatal("original file not independently readable", err)
			}
		} else if err == nil || len(got.Items) != 0 {
			t.Fatal(mode, "read unverified evidence")
		}
		if !bytes.Equal(s.raw, wire) || !bytes.Equal(s.blobs[blob], data) || len(s.blobs) != 2 || string(s.blobs[partial]) != "partial" {
			t.Fatal(mode, "inspection changed stage, committed payload or index")
		}
	}
	for _, mode := range []string{"accepted", "wrong provider checksum", "unproven target", "absent candidate"} {
		t.Run(mode, func(t *testing.T) {
			s.opened, s.loads, s.changed = nil, 0, false
			sum := fmt.Sprintf("%x", sha1.Sum(data))
			name := "owned.wav"
			if mode == "wrong provider checksum" {
				sum = strings.Repeat("b", 40)
			}
			if mode == "absent candidate" {
				name = "missing.wav"
			}
			view, err := InspectEnrolledImportCandidate(t.Context(), s, b, &originHistoryAccess{FolderBinding: b}, child, name, sum, int64(len(data)), func(before FolderListing) (bool, error) {
				if before.Current.ID != child || before.Current.Parent != "root" || before.Current.Revision != 3 || before.Version != ns.Version || before.Generation != d.Generation || len(before.Items) != 0 {
					t.Fatal("a candidate was exposed before the target was reviewed")
				}
				return mode != "unproven target", nil
			})
			switch mode {
			case "accepted":
				if err != nil || len(view.Items) != 1 || view.Items[0] != d.Records[0].Item || len(s.opened) != 1 || s.opened[0] != blob {
					t.Fatal("matching candidate not verified", err, view.Items)
				}
			case "wrong provider checksum":
				if err == nil || len(view.Items) != 0 || len(s.opened) != 1 || s.opened[0] != blob {
					t.Fatal("same-name same-length mismatch was not refused", err, view.Items)
				}
			default:
				if err != nil || len(view.Items) != 0 || len(s.opened) != 0 {
					t.Fatal("unreviewed or absent candidate caused payload access", err, view.Items)
				}
			}
			if !bytes.Equal(s.raw, wire) || !bytes.Equal(s.blobs[blob], data) ||
				len(s.blobs) != 2 || string(s.blobs[partial]) != "partial" {
				t.Fatal("candidate check changed the index, original file, or unrelated stage")
			}
		})
	}

}
