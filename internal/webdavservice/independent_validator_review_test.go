package webdavservice

import (
	"context"
	"errors"
	"golang.org/x/net/webdav"
	"io"
	"os"
	"sync/atomic"
	"testing"
)

// Count validator descriptors only, not the provider's pre-existing snapshot
// cloning I/O. The transparent wrapper delegates optional properties too.
func TestIndependentPUTValidatorReadsExactlyOldPlusNewBytes(t *testing.T) {
	svc, c, base := independentIfTLS(t)
	token, tag, expiry := independentIfReady(t, svc, c, base)
	var observed atomic.Int64
	svc.cfg.Resources = hashObservedResources{svc.cfg.Resources, &observed}
	payload := "new representation"
	status, body, h := req(t, c, base, "alice", "PUT", "/dav/file", payload, map[string]string{"If": "(" + token + " [" + tag + "])", "If-Match": tag})
	want(t, status, 204, body)
	if observed.Load() != int64(len("original")+len(payload)) {
		t.Fatal("unexpected old+new validator read cost", observed.Load())
	}
	if h.Get("ETag") != independentTag(payload) {
		t.Fatal("incorrect new digest")
	}
	ok, after := independentIfLease(t, svc, token)
	if !ok || !after.Equal(expiry) {
		t.Fatal("byte update modified lease expiry")
	}
}

type independentShortHashFS struct {
	webdav.FileSystem
	closed *atomic.Int32
}
type independentShortHashFile struct {
	webdav.File
	closed *atomic.Int32
}

func (f independentShortHashFS) OpenFile(c context.Context, n string, flag int, mode os.FileMode) (webdav.File, error) {
	file, e := f.FileSystem.OpenFile(c, n, flag, mode)
	if e != nil {
		return nil, e
	}
	return independentShortHashFile{file, f.closed}, nil
}
func (f independentShortHashFile) Read(p []byte) (int, error) {
	n, e := f.File.Read(p[:1])
	if e != nil {
		return n, e
	}
	return n, io.EOF
}
func (f independentShortHashFile) Close() error { f.closed.Add(1); return f.File.Close() }
func TestIndependentValidatorShortReadCannotMintDigestAndChargesActualPrefix(t *testing.T) {
	checked, info := validatorFixture(t, "abcdef", 6, 6)
	var closed atomic.Int32
	checked.FileSystem = independentShortHashFS{checked.FileSystem, &closed}
	tag, err := resourceETag(context.Background(), info)
	if tag != "" || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("truncated representation minted/fell back to a validator", tag, err)
	}
	if checked.validator.remaining != 5 {
		t.Fatal("budget did not charge actual prefix only", checked.validator.remaining)
	}
	if closed.Load() != 1 {
		t.Fatal("failed hash descriptor not joined/closed", closed.Load())
	}
}
