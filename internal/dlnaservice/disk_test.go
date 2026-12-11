package dlnaservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

func TestDiskSnapshotStreamsApprovedFileAndReclaimsReaders(t *testing.T) {
	path := t.TempDir() + "/owned-video"
	if e := os.WriteFile(path, []byte(strings.Repeat("0123456789", 100000)), 0600); e != nil {
		t.Fatal(e)
	}
	f, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	p, e := Import(context.Background(), DiskOptions{Directory: dir, MaxBytes: 2 << 20}, "owner-approved", []ImportResource{{ID: "movie", Title: "Owned video", MIME: "video/mp4", Reader: f}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { p.Close() })
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatal("named payloads left behind")
	}
	_ = os.WriteFile(path, []byte("replacement not shared"), 0600)
	snap, e := p.Snapshot(context.Background())
	if e != nil || len(snap.Resources) != 1 || snap.Resources[0].Size != 1000000 {
		t.Fatalf("snapshot %+v %v", snap, e)
	}
	r := snap.Resources[0]
	stream, e := p.Open(context.Background(), r.ID, r.Version)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = stream.Seek(123, io.SeekStart); e != nil {
		t.Fatal(e)
	}
	buf := make([]byte, 10)
	if _, e = io.ReadFull(stream, buf); e != nil || string(buf) != "3456789012" {
		t.Fatalf("seek stream %q %v", buf, e)
	}
	if _, e = p.Open(context.Background(), r.ID, "new-unapproved-version"); e == nil {
		t.Fatal("wrong version opened")
	}
	if e = p.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e = stream.Read(buf); e == nil {
		t.Fatal("revoked reader still readable")
	}
	stream.Close()
	if _, e = p.Snapshot(context.Background()); e == nil {
		t.Fatal("closed provider snapshot usable")
	}
}
func TestDiskSnapshotBudgetHashAndCancelledImport(t *testing.T) {
	p, e := Import(context.Background(), DiskOptions{Directory: t.TempDir(), MaxBytes: 3}, "approved", []ImportResource{{ID: "one", Title: "One", MIME: "audio/mpeg", Reader: io.NopCloser(strings.NewReader("1234"))}})
	if e == nil {
		p.Close()
		t.Fatal("import exceeded budget")
	}
	ctx, c := context.WithCancel(context.Background())
	c()
	if _, e = Import(ctx, DiskOptions{Directory: t.TempDir()}, "approved", nil); e == nil {
		t.Fatal("cancel ignored")
	}
	p, e = Import(context.Background(), DiskOptions{Directory: t.TempDir()}, "approved", []ImportResource{{ID: "one", Title: "One", MIME: "audio/mpeg", Reader: io.NopCloser(strings.NewReader("1234"))}})
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	snap, _ := p.Snapshot(context.Background())
	if snap.Resources[0].ETag != fmt.Sprintf("%x", sha256.Sum256([]byte("1234"))) {
		t.Fatal("wrong content hash")
	}
}

type patternReader struct{ offset int64 }

func (r *patternReader) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = byte((r.offset + int64(i)) % 251)
	}
	r.offset += int64(len(b))
	return len(b), nil
}
func TestLargeOwnedMediaStreamsRangeBeyondStaticSnapshotLimit(t *testing.T) {
	const size = int64(32 << 20)
	path := t.TempDir() + "/owned-large-video"
	f, e := os.Create(path)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = io.CopyN(f, &patternReader{}, size); e != nil {
		t.Fatal(e)
	}
	f.Close()
	source, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	p, e := Import(context.Background(), DiskOptions{Directory: t.TempDir(), MaxBytes: size}, "large-approved", []ImportResource{{ID: "large", Title: "Large owned video", MIME: "video/mp4", Reader: source}})
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	snap, _ := p.Snapshot(context.Background())
	digest, e := Digest(snap)
	if e != nil {
		t.Fatal(e)
	}
	s, e := Start(context.Background(), Config{DeviceID: "12345678-1234-1234-1234-123456789abc", FriendlyName: "Owned large media", ApprovedShareID: snap.ApprovalID, ApprovedDigest: digest}, p)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close(context.Background())
	const offset = int64(31<<20) + 123
	code, h, body := request(t, "GET", s.Address()+"/media/large", "", map[string]string{"Range": fmt.Sprintf("bytes=%d-%d", offset, offset+4095)})
	if code != 206 || h.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", offset, offset+4095, size) || len(body) != 4096 {
		t.Fatalf("large stream %d %v length %d", code, h, len(body))
	}
	for i, c := range []byte(body) {
		if c != byte((offset+int64(i))%251) {
			t.Fatalf("range offset byte %d", i)
		}
	}
}

type onceRequiredSource struct {
	io.Reader
	calls int
}

func (r *onceRequiredSource) Close() error { r.calls++; return nil }
func TestImportClosesEachTransferredSourceOnce(t *testing.T) {
	r := &onceRequiredSource{Reader: strings.NewReader("owned")}
	p, e := Import(context.Background(), DiskOptions{Directory: t.TempDir()}, "approved", []ImportResource{{ID: "one", Title: "One", MIME: "audio/mpeg", Reader: r}})
	if e != nil {
		t.Fatal(e)
	}
	p.Close()
	if r.calls != 1 {
		t.Fatalf("source closed %d times, expected one ownership transfer", r.calls)
	}
}

func TestDiskImportClosesHandleOnAnonymousFactoryFailure(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "media-")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Remove(f.Name()); err != nil {
		t.Fatal(err)
	}
	factoryErr := fmt.Errorf("anonymous storage failed")
	p, err := Import(context.Background(), DiskOptions{OpenAnonymous: func() (*os.File, error) {
		return f, factoryErr
	}}, "approved", []ImportResource{{ID: "one", Title: "One", MIME: "audio/mpeg", Reader: io.NopCloser(strings.NewReader("1234"))}})
	if p != nil || err != factoryErr {
		t.Fatalf("unexpected import result: %v %v", p, err)
	}
	if _, err := f.Stat(); err == nil {
		t.Fatal("failed anonymous factory left its transferred handle open")
	}
}

func TestDiskSpoolFailsClosedIfUnlinkCannotBeCommitted(t *testing.T) {
	dir := t.TempDir()
	syncErr := fmt.Errorf("directory sync failed")
	called := false
	f, err := createDiskSpool(dir, func() error {
		called = true
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 0 {
			t.Fatalf("path still visible when syncing directory: %v %v", entries, err)
		}
		return syncErr
	})
	if f != nil {
		f.Close()
		t.Fatal("a writable handle escaped the failed unlink barrier")
	}
	if !called || !errors.Is(err, syncErr) {
		t.Fatalf("missing unlink barrier error: %v", err)
	}
}
