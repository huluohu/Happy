package cloudstorage

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"strings"
	"time"
)

// These handles address only the latest roster in one QR lease. Provider
// identifiers supplied by the browser are never used to traverse children.
const alipanFolderHandlePrefix = "ali-view."
const maxAlipanFolderDepth = 12

type alipanFolderTarget struct {
	chain           []Entry
	file            Entry
	folderSelection bool
}

type AlipanFolderPage struct {
	Catalog
	Path      []string `json:"path"`
	Up        string   `json:"up"`
	Selection string   `json:"selection,omitempty"`
}

func alipanViewHandle() (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", ErrProvider
	}
	return alipanFolderHandlePrefix + base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func (c *BrowserConnection) alipanView(ctx context.Context, owner, handle string, use func(context.Context, *browserLease, *alipanReadContract, alipanFolderTarget) error) error {
	if c.alipanQR == nil || len(handle) > len(alipanFolderHandlePrefix)+32 || !c.archiveBusy.CompareAndSwap(false, true) {
		return ErrScope
	}
	defer c.archiveBusy.Store(false)
	c.mu.Lock()
	c.prune(c.clock())
	l := c.lease
	if !l.owned(owner) {
		c.mu.Unlock()
		return ErrScope
	}
	reader, ok := l.reader.(*alipanReadContract)
	target, listed := l.alipanFolderView[handle]
	remaining := l.expires.Sub(c.clock())
	c.mu.Unlock()
	if !ok || reader.owner == "" || (handle != "" && !listed) || remaining <= 0 {
		return ErrScope
	}
	if remaining > 45*time.Second {
		remaining = 45 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	ctx, done := browserOperation(ctx, l.ctx)
	defer done()
	if ctx.Err() != nil {
		return ErrScope
	}
	scoped := *reader
	scoped.folderRoot, scoped.folderChain = reader.folder, target.chain
	if len(target.chain) != 0 {
		scoped.folder = target.chain[len(target.chain)-1].ID
	}
	if err := use(ctx, l, &scoped, target); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lease != l || ctx.Err() != nil || !c.clock().Before(l.expires) {
		return ErrScope
	}
	return nil
}

func (c *BrowserConnection) ListAlipanFolder(ctx context.Context, owner, handle string) (AlipanFolderPage, error) {
	var out AlipanFolderPage
	err := c.alipanView(ctx, owner, handle, func(ctx context.Context, l *browserLease, r *alipanReadContract, target alipanFolderTarget) error {
		if target.file.ID != "" || target.folderSelection {
			return ErrScope
		}
		cat, err := r.List(ctx)
		if err != nil {
			return err
		}
		chain := target.chain
		out = AlipanFolderPage{Catalog: cat, Path: make([]string, 0, len(chain))}
		next := map[string]alipanFolderTarget{}
		add := func(value alipanFolderTarget) (string, error) {
			key, err := alipanViewHandle()
			if err != nil {
				return "", err
			}
			if _, duplicate := next[key]; duplicate {
				return "", ErrIncomplete
			}
			next[key] = value
			return key, nil
		}
		for _, row := range chain {
			out.Path = append(out.Path, row.Name)
		}
		if len(chain) > 0 && (c.alipanWrite != nil || c.alipanRecovery != nil) {
			out.Selection, err = add(alipanFolderTarget{chain: chain, folderSelection: true})
			if err != nil {
				return err
			}
		}
		if len(chain) > 1 {
			out.Up, err = add(alipanFolderTarget{chain: chain[:len(chain)-1]})
			if err != nil {
				return err
			}
		}
		// Root files keep the existing direct-folder API. Nested files and
		// folder buttons only carry short-lived, opaque Happy handles.
		for i, row := range cat.Entries {
			if row.Kind == KindFolder {
				if len(chain) >= maxAlipanFolderDepth {
					out.Entries[i].ID = "" // display the name, with no deeper action
					continue
				}
				child := append(append([]Entry(nil), chain...), row)
				out.Entries[i].ID, err = add(alipanFolderTarget{chain: child})
			} else if len(chain) != 0 {
				out.Entries[i].ID, err = add(alipanFolderTarget{chain: chain, file: row})
			}
			if err != nil {
				return err
			}
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.lease != l || ctx.Err() != nil || !c.clock().Before(l.expires) {
			return ErrScope
		}
		l.alipanFolderView = next
		return nil
	})
	if err != nil {
		return AlipanFolderPage{}, err
	}
	return out, nil
}

func isAlipanViewHandle(id string) bool { return strings.HasPrefix(id, alipanFolderHandlePrefix) }

func (c *BrowserConnection) withAlipanFolderFile(ctx context.Context, owner, handle string, selected *Entry, use func(context.Context, Download) error) error {
	return c.alipanView(ctx, owner, handle, func(ctx context.Context, _ *browserLease, r *alipanReadContract, target alipanFolderTarget) error {
		if !isAlipanViewHandle(handle) || len(target.chain) == 0 || target.file.Kind != KindBinary || use == nil {
			return ErrScope
		}
		wire := target.file
		wire.ID = handle
		if selected != nil && *selected != wire {
			return ErrScope
		}
		out, err := r.downloadChecked(ctx, target.file.ID, nil, &target.file)
		if err != nil {
			return err
		}
		defer clear(out.Data)
		out.Entry = wire
		return use(ctx, out)
	})
}

// Recheck the same exact drive, kind and parent chain, from the registered
// boundary down. Without a provider snapshot this is an observed membership
// check, not a guarantee against an out-and-back move between observations.
func (c *alipanReadContract) checkFolderChain(ctx context.Context) error {
	parent := c.folderRoot
	for _, expected := range c.folderChain {
		var file alipanFile
		if err := c.call(ctx, http.MethodPost, "/adrive/v1.0/openFile/get",
			map[string]string{"drive_id": c.drive, "file_id": expected.ID}, &file); err != nil {
			return err
		}
		p := *c
		p.folder, p.folderChain = parent, nil
		got, err := p.project(file)
		if err != nil || got.Kind != KindFolder || got.ID != expected.ID || got.Name != expected.Name {
			return ErrScope
		}
		parent = got.ID
	}
	return nil
}
