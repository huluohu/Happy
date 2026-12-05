package cloudstorage

// Unregistered reference for the public Quark CDN 1.0.20-5be3987 artifact.
// No code in this file launches a process, handles Quark credentials, or
// performs network access. The runner is owned by the isolated acceptance test.
import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const quarkCDN120 = "quark-cdn-1.0.20-5be3987"

// The CDN program writes result then artifact for browse --all, unlike the
// newer task-dir contract. The result preview must not supply catalog entries.
func quarkCDNCatalog(stage *os.Root, bucket, folder string, stdout []byte) (Catalog, error) {
	if !quarkIdentifier(folder) || folder == "0" {
		return Catalog{}, ErrScope
	}
	if len(stdout) > 2*(quarkMaxLine+1) {
		return Catalog{}, ErrIncomplete
	}
	head, tail, ok := bytes.Cut(bytes.TrimSuffix(stdout, []byte("\n")), []byte("\n"))
	var r, a quarkResult
	if !ok || !quarkJSONObject(head, &r) || !quarkJSONObject(tail, &a) || r.Action != "browse" || r.Type != "result" || a.Action != "browse" || a.Type != "artifact" {
		return Catalog{}, ErrIncomplete
	}
	if r.Code == nil || a.Code == nil || *r.Code != 0 || *a.Code != 0 {
		return Catalog{}, ErrProvider
	}
	var result struct {
		Total *int `json:"total"`
	}
	var artifact struct {
		Path   string `json:"file_path"`
		Count  *int   `json:"count"`
		Format string `json:"format"`
	}
	if !quarkJSONObject(r.Data, &result) || !quarkJSONObject(a.Data, &artifact) ||
		result.Total == nil || artifact.Count == nil || *result.Total != *artifact.Count || artifact.Format != "jsonl" {
		return Catalog{}, ErrIncomplete
	}
	// No parent ID in either summary. A nonempty catalog must prove scope on
	// every row; an empty report cannot prove which directory was queried.
	if *artifact.Count == 0 {
		return Catalog{}, ErrIncomplete
	}
	return quarkCatalogArtifact(stage, bucket, artifact.Path, folder, *artifact.Count)
}

func quarkCDNFileEntry(e Entry, expected [sha256.Size]byte) bool {
	return e.Kind == KindBinary && e.Bytes >= 0 && e.Bytes <= maxBinary && quarkIdentifier(e.ID) &&
		safeName(e.Name) && filepath.IsLocal(e.Name) && filepath.Base(e.Name) == e.Name &&
		!strings.ContainsAny(e.Name, `/\`) && e.Name != "." && expected != ([sha256.Size]byte{})
}

func quarkCDNDownload(stage *os.Root, stdout []byte, e Entry, expected [sha256.Size]byte) (Download, error) {
	if !quarkCDNFileEntry(e, expected) {
		return Download{}, ErrInvalid
	}
	if len(stdout) > maxMetadata {
		return Download{}, ErrIncomplete
	}
	lines := bytes.Split(bytes.TrimSuffix(stdout, []byte("\n")), []byte("\n"))
	if len(lines) > 128 {
		return Download{}, ErrIncomplete
	}
	for i, line := range lines {
		var record quarkResult
		if !quarkJSONObject(line, &record) || record.Action != "download" {
			return Download{}, ErrIncomplete
		}
		if i < len(lines)-1 {
			if record.Type != "progress" || record.Code != nil {
				return Download{}, ErrIncomplete
			}
			continue
		}
		if record.Type != "result" || record.Code == nil || *record.Code != 0 {
			return Download{}, ErrProvider
		}
		var data struct {
			Name string `json:"fileName"`
			Path string `json:"filePath"`
		}
		if !quarkJSONObject(record.Data, &data) || data.Name != e.Name || filepath.Base(data.Path) != e.Name {
			return Download{}, ErrIncomplete
		}
		content, err := quarkStagedBytes(stage, "download", data.Path, maxBinary)
		if err != nil || int64(len(content)) != e.Bytes {
			return Download{}, ErrIncomplete
		}
		sum := sha256.Sum256(content)
		if sum != expected {
			clear(content)
			return Download{}, ErrIncomplete
		}
		return Download{Entry: e, Data: content, SHA256: hex.EncodeToString(sum[:])}, nil
	}
	return Download{}, ErrIncomplete
}

// quarkCDNReference models a memory-only grant to one directory. No grant is
// rehydrated on restart. "Expected" is an independent content digest, not
// derived from the command output or assumed from the provider's content_hash.
type quarkCDNLease struct {
	folder string
	ctx    context.Context
	cancel context.CancelFunc
}
type quarkCDNReference struct {
	mu         sync.Mutex
	lease      *quarkCDNLease
	inFlight   atomic.Bool
	run        func(context.Context, string, ...string) (*os.Root, string, []byte, error)
	cleanStage func(string)
}

func (q *quarkCDNReference) connect(folder string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.run == nil || !quarkIdentifier(folder) || folder == "0" || q.lease != nil {
		return ErrScope
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	q.lease = &quarkCDNLease{folder, ctx, cancel}
	return nil
}

func (q *quarkCDNReference) connected() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.lease != nil && q.lease.ctx.Err() == nil
}

func (q *quarkCDNReference) finishStage(stage *os.Root) {
	name := stage.Name()
	_ = stage.Close()
	if q.cleanStage != nil {
		q.cleanStage(name)
	}
}

func (q *quarkCDNReference) disconnect() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.lease != nil {
		q.lease.cancel()
		q.lease = nil
	}
}

func (q *quarkCDNReference) operation(parent context.Context, fn func(context.Context, *quarkCDNLease) error) error {
	if parent == nil || !q.inFlight.CompareAndSwap(false, true) {
		return ErrScope
	}
	defer q.inFlight.Store(false)
	q.mu.Lock()
	l := q.lease
	q.mu.Unlock()
	if l == nil || l.ctx.Err() != nil || parent.Err() != nil {
		return ErrScope
	}
	bounded, cancel := context.WithTimeout(parent, 60*time.Second)
	defer cancel()
	ctx, finish := browserOperation(bounded, l.ctx)
	defer finish()
	if ctx.Err() != nil {
		return ErrScope
	}
	if err := fn(ctx, l); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ErrScope
	}
	return nil
}

func (q *quarkCDNReference) browse(ctx context.Context) (Catalog, error) {
	var out Catalog
	if err := q.operation(ctx, func(ctx context.Context, l *quarkCDNLease) error {
		var err error
		out, err = q.browseCurrent(ctx, l)
		return err
	}); err != nil {
		return Catalog{}, err
	}
	return out, nil
}

func (q *quarkCDNReference) browseCurrent(ctx context.Context, l *quarkCDNLease) (Catalog, error) {
	if ctx.Err() != nil || l.ctx.Err() != nil {
		return Catalog{}, ErrScope
	}
	stage, bucket, out, err := q.run(ctx, quarkCDN120, "browse", l.folder)
	if stage != nil {
		defer q.finishStage(stage)
	}
	if err != nil {
		return Catalog{}, ErrProvider
	}
	if ctx.Err() != nil || l.ctx.Err() != nil {
		return Catalog{}, ErrScope
	}
	return quarkCDNCatalog(stage, bucket, l.folder, out)
}

func (q *quarkCDNReference) downloadCurrent(ctx context.Context, l *quarkCDNLease, selected Entry, digest [sha256.Size]byte) (Download, error) {
	if !quarkCDNFileEntry(selected, digest) {
		return Download{}, ErrInvalid
	}
	assertCurrent := func() error {
		c, e := q.browseCurrent(ctx, l)
		if e != nil {
			return e
		}
		for _, entry := range c.Entries {
			if entry == selected {
				return nil
			}
		}
		return ErrScope
	}
	if e := assertCurrent(); e != nil {
		return Download{}, e
	}
	if ctx.Err() != nil || l.ctx.Err() != nil {
		return Download{}, ErrScope
	}
	stage, _, out, e := q.run(ctx, quarkCDN120, "download", selected.ID)
	if stage != nil {
		defer q.finishStage(stage)
	}
	if e != nil {
		return Download{}, ErrProvider
	}
	if ctx.Err() != nil || l.ctx.Err() != nil {
		return Download{}, ErrScope
	}
	content, e := quarkCDNDownload(stage, out, selected, digest)
	if e != nil {
		return Download{}, e
	}
	if e := assertCurrent(); e != nil {
		clear(content.Data)
		return Download{}, e
	}
	if ctx.Err() != nil || l.ctx.Err() != nil {
		clear(content.Data)
		return Download{}, ErrScope
	}
	return content, nil
}

func (q *quarkCDNReference) download(ctx context.Context, selected Entry, digest [sha256.Size]byte) (Download, error) {
	var out Download
	if e := q.operation(ctx, func(ctx context.Context, l *quarkCDNLease) error {
		var e error
		out, e = q.downloadCurrent(ctx, l, selected, digest)
		return e
	}); e != nil {
		clear(out.Data)
		return Download{}, e
	}
	return out, nil
}

// withImportSource hands exact bytes to an owned local transaction only after
// authorization, before/after catalog and independent digest verification.
// It launches no vendor CLI and is not enabled in the product.
func (q *quarkCDNReference) withImportSource(ctx context.Context, selected Entry, digest [sha256.Size]byte, use func(context.Context, Download) error) error {
	if use == nil {
		return ErrInvalid
	}
	return q.operation(ctx, func(ctx context.Context, l *quarkCDNLease) error {
		out, e := q.downloadCurrent(ctx, l, selected, digest)
		if e != nil {
			return e
		}
		defer clear(out.Data)
		if ctx.Err() != nil || l.ctx.Err() != nil {
			return ErrScope
		}
		return use(ctx, out)
	})
}
