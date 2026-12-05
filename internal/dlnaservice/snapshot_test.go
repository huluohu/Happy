package dlnaservice

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func fixtureResource(id, title, mime, data string) Resource {
	return Resource{ID: id, Version: "v1", Title: title, MIME: mime, Size: int64(len(data)), ETag: fmt.Sprintf("%x", sha256.Sum256([]byte(data)))}
}
func TestSnapshotApprovalDigestImmutabilityAndBudgets(t *testing.T) {
	snap := Snapshot{ApprovalID: "share-one", Resources: []Resource{fixtureResource("track-1", "Audio & One", "audio/mpeg", "owned audio fixture")}}
	digest, err := Digest(snap)
	if err != nil || len(digest) != 64 {
		t.Fatalf("digest: %q %v", digest, err)
	}
	cfg := Config{DeviceID: "12345678-1234-1234-1234-123456789abc", FriendlyName: "Owned media", ApprovedShareID: "share-one", ApprovedDigest: digest}
	idx, err := loadSnapshot(context.Background(), cfg, &testProvider{snap: snap})
	if err != nil {
		t.Fatal(err)
	}
	snap.Resources[0].Title = "CHANGED"
	if idx.resources[0].Title != "Audio & One" {
		t.Fatal("snapshot metadata not owned")
	}
	if _, err = loadSnapshot(context.Background(), cfg, &testProvider{snap: snap}); err == nil {
		t.Fatal("changed approved metadata accepted")
	}
	snap.Resources[0].Title = "Audio & One"
	cfg.ApprovedShareID = "other"
	if _, err = loadSnapshot(context.Background(), cfg, &testProvider{snap: snap}); err == nil {
		t.Fatal("wrong approval accepted")
	}
	cfg.ApprovedShareID = "share-one"
	cfg.Limits.MaxSnapshotBytes = 2
	if _, err = loadSnapshot(context.Background(), cfg, &testProvider{snap: snap}); err == nil {
		t.Fatal("byte budget ignored")
	}
	for _, id := range []string{"0", "../private", "a/b", strings.Repeat("x", 129)} {
		snap.Resources[0].ID = id
		if _, e := Digest(snap); e == nil {
			t.Fatalf("unsafe id %q accepted", id)
		}
	}
}
func TestStableDigestAndDuplicateIDs(t *testing.T) {
	a := fixtureResource("a", "A", "image/jpeg", "12")
	b := fixtureResource("b", "B", "video/mp4", "34")
	s := Snapshot{ApprovalID: "approved", Resources: []Resource{b, a}}
	d, e := Digest(s)
	if e != nil {
		t.Fatal(e)
	}
	s.Resources = []Resource{a, b}
	d2, _ := Digest(s)
	if d != d2 {
		t.Fatal("order changed digest")
	}
	s.Resources = []Resource{a, a}
	if _, e = Digest(s); e == nil {
		t.Fatal("duplicate resource id accepted")
	}
}
