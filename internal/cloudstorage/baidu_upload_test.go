//go:build linux || darwin

package cloudstorage

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBaiduUploadIntentBytesAndRestartFence(t *testing.T) {
	d, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(d, "journal")
	if e = os.Mkdir(p, 0700); e != nil {
		t.Fatal(e)
	}
	identity := strings.Repeat("a", 64)
	if err := os.WriteFile(filepath.Join(p, "baidu-journal.identity"), []byte(identity+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f, e := openBaiduUploadFence(p, identity)
	if e != nil {
		t.Fatal(e)
	}
	c := &BrowserConnection{provider: "baidu", clock: time.Now, baiduUpload: &baiduBrowserUpload{app: "approved-app", fence: f}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.lease = &browserLease{owner: "owner", ctx: ctx, cancel: cancel, reader: &BaiduApprovedCatalog{folder: "/approved"}, expires: time.Now().Add(time.Minute)}
	original := []byte("synthetic product input")
	digest := fmt.Sprintf("%x", sha256.Sum256(original))
	for _, name := range []string{"/escape", "../escape", "..", "x\\evil", " ", strings.Repeat("x", 201)} {
		if _, e = c.PrepareBaiduUpload("owner", "", name, digest, len(original)); e == nil {
			t.Fatal("unsafe name", name)
		}
	}
	ticket, e := c.PrepareBaiduUpload("owner", "", "owned.txt", digest, len(original))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = c.CommitBaiduUpload(ctx, "wrong owner", ticket, original); e == nil {
		t.Fatal("other owner")
	}
	altered := append([]byte{}, original...)
	altered[0] = '!'
	if _, e = c.CommitBaiduUpload(ctx, "owner", ticket, altered); e == nil {
		t.Fatal("accepted changed bytes")
	}
	if _, e = c.CommitBaiduUpload(ctx, "owner", ticket, original); e == nil {
		t.Fatal("accepted consumed ticket")
	}
	if files, _ := os.ReadDir(p); len(files) != 1 {
		t.Fatal("invalid input wrote journal")
	}
	if f.priorExactBaidu("approved-app", "/approved", "owned.txt", digest, len(original)) {
		t.Fatal("unattempted file had a prior reservation")
	}
	if e = f.reserveBaidu("approved-app", "/approved", "owned.txt", digest, len(original)); e != nil {
		t.Fatal(e)
	}
	restarted, e := openBaiduUploadFence(p, identity)
	if e != nil {
		t.Fatal(e)
	}
	if !restarted.priorExactBaidu("approved-app", "/approved", "owned.txt", digest, len(original)) ||
		restarted.priorExactBaidu("approved-app", "/approved", "owned.txt", digest, len(original)+1) ||
		restarted.priorExactBaidu("approved-app", "/approved", "owned.txt", strings.Repeat("b", 64), len(original)) ||
		restarted.priorExactBaidu("approved-app", "/wrong", "owned.txt", digest, len(original)) {
		t.Fatal("prior-reservation readback did not bind exact scope and bytes")
	}
	if e = restarted.reserveBaidu("approved-app", "/approved", "OWNED.txt", digest, len(original)); e != ErrBaiduUploadReserved {
		t.Fatal("restart allowed repeat", e)
	}
	ticket, e = c.PrepareBaiduUpload("owner", "", "owned.txt", digest, len(original))
	if e != nil {
		t.Fatal(e)
	}
	got, e := c.CommitBaiduUpload(ctx, "owner", ticket, original)
	if e != nil || got.Status != "reserved" {
		t.Fatal("durable reservation lost", got, e)
	}
	originalJournal := p + ".kept"
	if e := os.Rename(p, originalJournal); e != nil {
		t.Fatal(e)
	}
	refuses := func() {
		t.Helper()
		if _, err := openBaiduUploadFence(p, identity); err == nil {
			t.Fatal("replacement or missing journal was admitted after restart")
		}
		if err := restarted.reserveBaidu("approved-app", "/approved", "other.txt", digest, len(original)); err != ErrBaiduUploadReserved {
			t.Fatal("running gateway accepted a substituted journal", err)
		}
	}
	refuses()
	if e := os.Mkdir(p, 0700); e != nil {
		t.Fatal(e)
	}
	refuses()
	marker := filepath.Join(p, "baidu-journal.identity")
	if e := os.WriteFile(marker, []byte(strings.Repeat("b", 64)+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	refuses()
	if e := os.Remove(marker); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(filepath.Join(originalJournal, "baidu-journal.identity"), marker); e != nil {
		t.Fatal(e)
	}
	refuses()
	if e := os.Rename(p, p+".rejected"); e != nil {
		t.Fatal(e)
	}
	if e := os.Rename(originalJournal, p); e != nil {
		t.Fatal(e)
	}
	restored, e := openBaiduUploadFence(p, identity)
	if e != nil {
		t.Fatal(e)
	}
	if err := restored.reserveBaidu("approved-app", "/approved", "owned.txt", digest, len(original)); err != ErrBaiduUploadReserved {
		t.Fatal("original fence did not survive restore", err)
	}
	entry := filepath.Join(p, baiduAttemptEntry("approved-app", "/approved", "owned.txt"))
	if err := os.Rename(entry, entry+".other"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(entry+".other", entry); err != nil {
		t.Fatal(err)
	}
	if restored.priorExactBaidu("approved-app", "/approved", "owned.txt", digest, len(original)) {
		t.Fatal("symlink minted prior-record evidence")
	}
	if err := restored.reserveBaidu("approved-app", "/approved", "owned.txt", digest, len(original)); err != ErrBaiduUploadReserved {
		t.Fatal("ambiguous local custody must still fence replay", err)
	}
}

func TestBaiduUploadPartitionAndValidateNeededSet(t *testing.T) {
	payload := make([]byte, BaiduUploadLimit)
	for i := range payload {
		payload[i] = byte(i/baiduUploadPartSize + 1)
	}
	for _, n := range []int{1, baiduUploadPartSize, 2*baiduUploadPartSize + 1, BaiduUploadLimit} {
		parts, hashes := baiduUploadBlocks(payload[:n])
		if len(parts) != (n+baiduUploadPartSize-1)/baiduUploadPartSize || len(parts) != len(hashes) {
			t.Fatalf("wrong number of parts for %d bytes", n)
		}
		for i, part := range parts {
			start := i * baiduUploadPartSize
			end := min(start+baiduUploadPartSize, n)
			if !slices.Equal(payload[start:end], part) || hashes[i] != fmt.Sprintf("%x", md5.Sum(part)) {
				t.Fatalf("incorrect part %d or digest", i)
			}
		}
	}
	wanted := []int{3, 1}
	ordered, ok := baiduNeededParts(wanted, 4)
	if !ok || !slices.Equal(ordered, []int{1, 3}) || !slices.Equal(wanted, []int{3, 1}) {
		t.Fatal("provider partial set was altered or not normalized")
	}
	for _, invalid := range [][]int{nil, {-1}, {4}, {1, 1}, {0, 1, 2, 3, 4}} {
		if _, ok := baiduNeededParts(invalid, 4); ok {
			t.Fatalf("invalid set accepted: %v", invalid)
		}
	}
	if _, ok := baiduNeededParts([]int{}, 4); !ok {
		t.Fatal("explicit no-missing-block receipt should be supported")
	}
}

func TestBaiduPriorAttemptRequiresOriginalCustodyAndCanonicalRecord(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const app, folder, name = "approved-app", "/approved", "owned.txt"
	identity := strings.Repeat("a", 64)
	journal := filepath.Join(base, "journal")
	makeRoot := func() {
		t.Helper()
		if err := os.Mkdir(journal, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(journal, baiduFenceMarker), []byte(identity+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	makeRoot()
	pin, err := BaiduUploadJournalFingerprint(journal)
	if err != nil {
		t.Fatal(err)
	}
	fence, err := openBaiduUploadFence(journal, identity, pin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fence.(*pinnedBaiduFence).root.Close() })
	digest, changed := strings.Repeat("a", 64), strings.Repeat("b", 64)
	assert := func(digest string, size int, want baiduPriorAttempt) {
		t.Helper()
		if got := fence.lookupPriorBaidu(app, folder, name, digest, size); got != want {
			t.Fatalf("reservation state = %v, wanted %v", got, want)
		}
	}
	assert(digest, 4, baiduPriorAbsent)
	if err = fence.reserveBaidu(app, folder, name, digest, 4); err != nil {
		t.Fatal(err)
	}
	assert(digest, 4, baiduPriorExact)
	assert(changed, 4, baiduPriorDifferent)
	assert(digest, 5, baiduPriorDifferent)
	file := filepath.Join(journal, baiduAttemptEntry(app, folder, name))
	if err := os.WriteFile(file, []byte("v1 04 "+digest+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	assert(digest, 4, baiduPriorUnavailable)
	if err := os.Rename(journal, journal+".original"); err != nil {
		t.Fatal(err)
	}
	makeRoot() // Same marker, different root; an ENOENT here does not mean absent.
	assert(digest, 4, baiduPriorUnavailable)
}
