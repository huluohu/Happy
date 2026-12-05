package dlnaservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"testing"
)

// Test-only provider uses real owned fixture files. It pins the exact bytes before
// returning a read-only stream. Production code uses DiskSnapshot (not this helper).
type testProvider struct {
	snap           Snapshot
	paths          map[string]string
	mu             sync.Mutex
	opened, closed int
}

func (p *testProvider) Snapshot(context.Context) (Snapshot, error) { return p.snap, nil }
func (p *testProvider) Open(ctx context.Context, id, version string) (ReadSeekCloser, error) {
	for _, r := range p.snap.Resources {
		if r.ID == id && r.Version == version {
			f, e := os.Open(p.paths[id])
			if e != nil {
				return nil, e
			}
			h := sha256.New()
			n, e := io.Copy(h, f)
			if e != nil || n != r.Size || fmt.Sprintf("%x", h.Sum(nil)) != r.ETag {
				f.Close()
				return nil, errors.New("changed")
			}
			f.Seek(0, 0)
			p.mu.Lock()
			p.opened++
			p.mu.Unlock()
			return &trackedFile{File: f, p: p}, nil
		}
	}
	return nil, errors.New("not found")
}

type trackedFile struct {
	*os.File
	p    *testProvider
	once sync.Once
}

func (f *trackedFile) Close() error {
	e := f.File.Close()
	f.once.Do(func() { f.p.mu.Lock(); f.p.closed++; f.p.mu.Unlock() })
	return e
}
func fixtureProvider(t *testing.T) *testProvider {
	t.Helper()
	p := &testProvider{snap: Snapshot{ApprovalID: "owned-share", Resources: []Resource{fixtureResource("b", "Beta", "video/mp4", "0123456789"), fixtureResource("a", "A & Audio", "audio/mpeg", "hello owned media")}}, paths: map[string]string{}}
	for _, r := range p.snap.Resources {
		path := t.TempDir() + "/fixture"
		data := "0123456789"
		if r.ID == "a" {
			data = "hello owned media"
		}
		if e := os.WriteFile(path, []byte(data), 0600); e != nil {
			t.Fatal(e)
		}
		p.paths[r.ID] = path
	}
	return p
}
