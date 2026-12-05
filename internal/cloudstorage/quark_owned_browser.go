package cloudstorage

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"os"
	"sync"
)

const QuarkOwnedProvider = "quark-reference"

// QuarkOwnedRunner is an in-process test boundary. Neither a CLI nor a
// vendor client is configured here. The two strings are a fixed operation
// and one folder/file identifier; workspace placement remains local.
type QuarkOwnedRunner func(context.Context, string, string, *os.Root) (string, []byte, error)

type QuarkOwnedBrowser struct {
	folder, label string
	digests       map[string][32]byte
	scratch       string
	runner        QuarkOwnedRunner
	mu            sync.Mutex
	op            sync.Mutex
	owner         string
	reference     *quarkCDNReference
	listed        map[string]Entry
	listingEpoch  uint64
	write         *quarkOwnedWriter
	review        *quarkWriteReview
	pairReview    *quarkPairReview
}

// NewQuarkOwnedBrowser is for an explicitly assembled isolated fixture only.
// None of Happy's runtime configuration paths register this constructor.
func NewQuarkOwnedBrowser(folder, label, scratch string, digests map[string][32]byte, run QuarkOwnedRunner) (*QuarkOwnedBrowser, error) {
	if !quarkIdentifier(folder) || folder == "0" || !safeName(label) || scratch == "" || run == nil {
		return nil, ErrInvalid
	}
	known := make(map[string][32]byte, len(digests))
	for id, digest := range digests {
		if !quarkIdentifier(id) || id == "0" || id == folder || digest == ([32]byte{}) {
			return nil, ErrInvalid
		}
		known[id] = digest
	}
	return &QuarkOwnedBrowser{folder: folder, label: label, scratch: scratch, digests: known, runner: run}, nil
}

func (c *QuarkOwnedBrowser) Status(owner string) BrowserStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	connected := c.reference != nil && c.owner == owner && c.reference.connected()
	return BrowserStatus{QuarkOwnedWrite: c.write != nil, Available: true, Folder: c.label, Connected: connected, Authorized: connected}
}
func (c *QuarkOwnedBrowser) Begin(owner string) (BrowserStart, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !safeName(owner) || (c.reference != nil && c.reference.connected()) {
		return BrowserStart{}, ErrScope
	}
	q := &quarkCDNReference{run: func(ctx context.Context, profile string, args ...string) (*os.Root, string, []byte, error) {
		if !quarkScheduleAllowed(ctx) || profile != quarkCDN120 || len(args) != 2 ||
			(args[0] != "browse" && args[0] != "download") || (args[0] == "browse" && args[1] != c.folder) {
			return nil, "", nil, ErrScope
		}
		if args[0] == "download" {
			if _, ok := c.digests[args[1]]; !ok {
				return nil, "", nil, ErrScope
			}
		}
		dir, err := os.MkdirTemp(c.scratch, "quark-invocation.")
		if err != nil {
			return nil, "", nil, ErrProvider
		}
		stage, err := os.OpenRoot(dir)
		if err != nil {
			_ = os.RemoveAll(dir)
			return nil, "", nil, ErrProvider
		}
		bucket, out, err := c.runner(ctx, args[0], args[1], stage)
		return stage, bucket, out, err
	}, cleanStage: func(name string) { _ = os.RemoveAll(name) }}
	if err := q.connect(c.folder); err != nil {
		return BrowserStart{}, err
	}
	if c.reference != nil {
		c.reference.disconnect()
	}
	c.owner, c.reference, c.listed, c.review, c.pairReview = owner, q, nil, nil, nil
	return BrowserStart{Folder: c.label}, nil
}

func (c *QuarkOwnedBrowser) Complete(context.Context, string, string, string) error { return ErrScope }
func (c *QuarkOwnedBrowser) Disconnect(owner string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reference != nil && c.owner == owner {
		c.reference.disconnect()
		c.owner, c.reference, c.listed, c.review, c.pairReview = "", nil, nil, nil, nil
	}
}

func (c *QuarkOwnedBrowser) List(ctx context.Context, owner string) (Catalog, error) {
	if ctx == nil || ctx.Err() != nil {
		return Catalog{}, ErrScope
	}
	c.mu.Lock()
	if c.reference == nil || c.owner != owner {
		c.mu.Unlock()
		return Catalog{}, ErrScope
	}
	q := c.reference
	c.listingEpoch++
	epoch := c.listingEpoch
	c.listed = nil // Even a busy/failed refresh revokes the previous listing.
	c.mu.Unlock()
	if !c.op.TryLock() {
		return Catalog{}, ErrScope
	}
	defer c.op.Unlock()
	if !c.currentListing(q, epoch) {
		return Catalog{}, ErrScope
	}
	cat, err := q.browse(ctx)
	if err != nil {
		return Catalog{}, err
	}
	active := make(map[string]Entry, len(cat.Entries))
	for i, e := range cat.Entries {
		cat.Entries[i].ID = ""
		if d, ok := c.digests[e.ID]; !ok || !quarkCDNFileEntry(e, d) {
			continue
		}
		var secret [24]byte
		if _, err := rand.Read(secret[:]); err != nil {
			return Catalog{}, ErrProvider
		}
		key := "quark-view." + base64.RawURLEncoding.EncodeToString(secret[:])
		if _, ok := active[key]; ok {
			return Catalog{}, ErrIncomplete
		}
		cat.Entries[i].ID = key
		active[key] = e
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reference != q || c.listingEpoch != epoch || !q.connected() || ctx.Err() != nil {
		return Catalog{}, ErrScope
	}
	c.listed = active
	return cat, nil
}

func (c *QuarkOwnedBrowser) currentListing(q *quarkCDNReference, epoch uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reference == q && c.listingEpoch == epoch && q.connected()
}

func (c *QuarkOwnedBrowser) Download(ctx context.Context, owner, id string) (out Download, err error) {
	err = c.read(ctx, owner, id, nil, func(_ context.Context, f Download) error {
		out = f
		out.Data = append([]byte(nil), f.Data...)
		return nil
	})
	if err != nil {
		clear(out.Data)
		return Download{}, err
	}
	return
}
func (c *QuarkOwnedBrowser) WithQuarkOwnedImportSource(ctx context.Context, owner string, selected Entry, use func(context.Context, Download) error) error {
	return c.read(ctx, owner, selected.ID, &selected, use)
}
func (c *QuarkOwnedBrowser) read(ctx context.Context, owner, id string, selected *Entry, use func(context.Context, Download) error) error {
	if use == nil || !c.op.TryLock() {
		return ErrScope
	}
	defer c.op.Unlock()
	c.mu.Lock()
	q := c.reference
	e, ok := c.listed[id]
	epoch := c.listingEpoch
	owns := q != nil && c.owner == owner
	c.mu.Unlock()
	if !owns || !ok {
		return ErrScope
	}
	wire := e
	wire.ID = id
	if selected != nil && wire != *selected {
		return ErrScope
	}
	d := c.digests[e.ID]
	err := q.withImportSource(ctx, e, d, func(call context.Context, file Download) error {
		if !c.currentListing(q, epoch) || call.Err() != nil {
			return ErrScope
		}
		file.Entry = wire
		return use(call, file)
	})
	if err != nil {
		c.mu.Lock()
		if c.reference == q && c.listingEpoch == epoch {
			c.listed = nil
		}
		c.mu.Unlock()
	}
	return err
}
