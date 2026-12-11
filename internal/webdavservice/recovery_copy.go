package webdavservice

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"time"
)

var (
	ErrRecoveryCopyStaged           = errors.New("webdav recovery not published; keep .happy-webdav-recovery and retry only in a new empty private destination")
	ErrRecoveryCopyPublishUncertain = errors.New("webdav recovery publication not confirmed; keep the destination intact and verify it before any retry")
)

const recoveryCopyStageName = ".happy-webdav-recovery"

type CommittedCopyReview struct {
	Digest  string `json:"digest"`
	Bytes   int64  `json:"bytes"`
	Entries int    `json:"entries"`
	Skipped int    `json:"skipped"`
}

type recoveryCopyRow struct {
	Name            string
	Directory       bool
	Size            int64
	SHA256          string
	PreserveTime    bool
	ModifiedSeconds int64
	ModifiedNanos   int
}
type recoveryCopyInventory struct {
	review  CommittedCopyReview
	rows    []recoveryCopyRow
	ignored []string
}

func recoveryPrivateEntry(root *os.Root, name string, dir bool, custody DescriptorCustody) (*os.File, error) {
	before, e := root.Lstat(name)
	if e != nil || dir != before.IsDir() || !dir && !before.Mode().IsRegular() {
		return nil, ErrUnavailable
	}
	f, e := root.Open(name)
	if e != nil {
		return nil, ErrUnavailable
	}
	after, e := f.Stat()
	if e != nil || !os.SameFile(before, after) || !custody(f, dir) {
		f.Close()
		return nil, ErrUnavailable
	}
	return f, nil
}
func recoveryReadBounded(ctx context.Context, f *os.File, limit int64) ([]byte, error) {
	raw, e := io.ReadAll(io.LimitReader(&contextReader{ctx: ctx, r: f}, limit))
	if e != nil || int64(len(raw)) >= limit {
		return nil, ErrUnavailable
	}
	return raw, nil
}
func recoverySHA(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// RecoverCommittedCopy inspects or copies an admitted storage domain. A
// cooperating caller must hold its exclusive gateway lifetime lock, recheck
// its metadata, and supply only an unrelated empty private destination.
func RecoverCommittedCopy(ctx context.Context, source, target *os.Root, service string, limits Limits,
	subjects []string, custody DescriptorCustody, pin, approved string, check, verifySource, verifyTarget func() error) (_ CommittedCopyReview, err error) {
	deny := func() (CommittedCopyReview, error) { return CommittedCopyReview{}, ErrUnavailable }
	if ctx == nil || ctx.Err() != nil || source == nil || !identifier(service) || custody == nil || check == nil || verifySource == nil ||
		target != nil && verifyTarget == nil || pin == "" || len(pin) > 256 || len(subjects) == 0 || len(subjects) > 64 || (approved == "") != (target == nil) {
		return deny()
	}
	if l, e := defaults(limits); e != nil || l != limits {
		return deny()
	}
	permitted := map[string]bool{}
	for _, id := range subjects {
		if !identifier(id) {
			return deny()
		}
		h := recoverySHA([]byte(id))
		if permitted[h] {
			return deny()
		}
		permitted[h] = true
	}
	live := func() error {
		if ctx.Err() != nil {
			return ErrUnavailable
		}
		if check() != nil || target != nil && verifyTarget() != nil {
			return ErrUnavailable
		}
		return nil
	}
	if live() != nil {
		return deny()
	}
	srcDir, e := recoveryPrivateEntry(source, ".", true, custody)
	if e != nil {
		return deny()
	}
	defer srcDir.Close()
	srcInfo, e := srcDir.Stat()
	if e != nil {
		return deny()
	}
	name := privateName(service)
	open := func(parent *os.Root) (*os.Root, error) {
		f, e := recoveryPrivateEntry(parent, name, true, custody)
		if e != nil {
			return nil, e
		}
		defer f.Close()
		first, e := f.Stat()
		if e != nil {
			return nil, ErrUnavailable
		}
		root, e := parent.OpenRoot(name)
		if e != nil {
			return nil, ErrUnavailable
		}
		next, e := root.Stat(".")
		if e != nil || !os.SameFile(first, next) {
			root.Close()
			return nil, ErrUnavailable
		}
		return root, nil
	}
	src, e := open(source)
	if e != nil {
		return deny()
	}
	defer src.Close()
	scan := func(root *os.Root) (recoveryCopyInventory, error) {
		return inventoryRecoveryCopy(ctx, root, service, pin, limits, permitted, custody, live)
	}
	plan, e := scan(src)
	if e != nil || live() != nil {
		return deny()
	}
	if target == nil {
		if verifySource() != nil || live() != nil {
			return deny()
		}
		return plan.review, nil
	}
	if plan.review.Digest != approved {
		return deny()
	}
	dstDir, e := recoveryPrivateEntry(target, ".", true, custody)
	if e != nil {
		return deny()
	}
	defer dstDir.Close()
	info, e := dstDir.Stat()
	if e != nil || os.SameFile(srcInfo, info) {
		return deny()
	}
	if entries, e := dstDir.ReadDir(1); e != io.EOF || len(entries) != 0 {
		return deny()
	}
	// Recover into a noncanonical parent, so failure or process interruption
	// cannot expose a manifest the ordinary target opener might adopt.
	if live() != nil || target.Mkdir(recoveryCopyStageName, 0700) != nil {
		return deny()
	}
	defer func() {
		if errors.Is(err, ErrUnavailable) {
			err = ErrRecoveryCopyStaged
		}
	}()
	stageDir, e := recoveryPrivateEntry(target, recoveryCopyStageName, true, custody)
	if e != nil {
		return deny()
	}
	defer stageDir.Close()
	stageInfo, e := stageDir.Stat()
	if e != nil {
		return deny()
	}
	stage, e := target.OpenRoot(recoveryCopyStageName)
	if e != nil {
		return deny()
	}
	defer stage.Close()
	stageRootInfo, e := stage.Stat(".")
	if e != nil || !os.SameFile(stageInfo, stageRootInfo) || stage.Mkdir(name, 0700) != nil {
		return deny()
	}
	dest, e := open(stage)
	if e != nil {
		return deny()
	}
	defer dest.Close()
	destInfo, e := dest.Stat(".")
	if e != nil {
		return deny()
	}
	bound := func(parent *os.Root, leaf string, expected os.FileInfo) bool {
		d, e := recoveryPrivateEntry(parent, leaf, true, custody)
		if e != nil {
			return false
		}
		defer d.Close()
		info, e := d.Stat()
		return e == nil && os.SameFile(info, expected)
	}
	// Write the ordinary manifest only inside the staging parent until all
	// destination checks, durable readback, and the final source check agree.
	var meta recoveryCopyRow
	syncDirs := []recoveryCopyRow{{Name: ".", Directory: true}}
	for _, row := range plan.rows {
		if e = live(); e != nil {
			return deny()
		}
		if row.Name == "manifest.json" {
			meta = row
			continue
		}
		if row.Directory {
			if e = dest.Mkdir(row.Name, 0700); e != nil {
				return deny()
			}
			syncDirs = append(syncDirs, row)
		} else if e = writeRecoveryCopyFile(ctx, src, dest, row, custody); e != nil {
			return deny()
		}
	}
	after, e := scan(src)
	if e != nil || after.review != plan.review || !slices.Equal(after.rows, plan.rows) ||
		!slices.Equal(after.ignored, plan.ignored) || live() != nil {
		return deny()
	}
	if e = writeRecoveryCopyFile(ctx, src, dest, meta, custody); e != nil {
		return deny()
	}
	for i := len(syncDirs) - 1; i >= 0; i-- {
		row := syncDirs[i]
		d, e := recoveryPrivateEntry(dest, row.Name, true, custody)
		if e != nil {
			return deny()
		}
		e = errors.Join(restoreRecoveryTime(dest, row), d.Sync(), d.Close())
		if e != nil {
			return deny()
		}
	}
	if stageDir.Sync() != nil {
		return deny()
	}
	actual, e := scan(dest)
	if e != nil || len(actual.ignored) != 0 || !slices.Equal(actual.rows, plan.rows) || live() != nil {
		return deny()
	}
	verified, e := OpenPrivateWithCustody(stage, service, custody)
	if e != nil {
		return deny()
	}
	sameVerified := os.SameFile(verified.info, destInfo)
	if e = verified.Close(); e != nil || !sameVerified || live() != nil || verifySource() != nil || live() != nil ||
		!bound(target, recoveryCopyStageName, stageInfo) || !bound(stage, name, destInfo) {
		return deny()
	}
	if e = publishCommittedRecoveryDir(stageDir, dstDir, name); e != nil {
		return deny()
	}
	// Both directory entries participate in the cross-directory rename. A
	// sync/readback failure now means uncertain publication, never refusal.
	if errors.Join(stageDir.Sync(), dstDir.Sync()) != nil || verifyTarget() != nil ||
		!bound(target, recoveryCopyStageName, stageInfo) || !bound(target, name, destInfo) {
		return CommittedCopyReview{}, ErrRecoveryCopyPublishUncertain
	}
	// Retain the staging parent (empty after success). Cleanup is not part
	// of this transaction and must not remove an operator's renamed data.
	return plan.review, nil
}

func inventoryRecoveryCopy(ctx context.Context, root *os.Root, service, pin string, limits Limits, subjects map[string]bool,
	custody DescriptorCustody, live func() error) (recoveryCopyInventory, error) {
	bad := func() (recoveryCopyInventory, error) { return recoveryCopyInventory{}, ErrUnavailable }
	if live() != nil {
		return bad()
	}
	meta, e := recoveryPrivateEntry(root, "manifest.json", false, custody)
	if e != nil {
		return bad()
	}
	raw, e := recoveryReadBounded(ctx, meta, 64<<10)
	meta.Close()
	var m manifest
	if e != nil || exactJSON(raw, &m) != nil || m.Service != service || m.Schema != 1 ||
		m.Limits != limits || m.Scopes == nil || len(m.Scopes) > len(subjects) {
		return bad()
	}
	inv := recoveryCopyInventory{rows: []recoveryCopyRow{{Name: "manifest.json", Size: int64(len(raw)), SHA256: recoverySHA(raw)}}}
	known := map[string]bool{}
	for scope, gen := range m.Scopes {
		if !subjects[scope] || known[gen] || !generation(gen) {
			return bad()
		}
		known[gen] = true
	}
	list, e := recoveryPrivateEntry(root, ".", true, custody)
	if e != nil {
		return bad()
	}
	entries, e := list.ReadDir(130)
	list.Close()
	if e != nil && e != io.EOF || len(entries) > 128 {
		return bad()
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	matched := 0
	for _, entry := range entries {
		if live() != nil {
			return bad()
		}
		n := entry.Name()
		if n == "manifest.json" {
			continue
		}
		if !known[n] {
			dir := generation(n)
			if !dir && (len(n) != 41 || !strings.HasPrefix(n, "manifest-") || !hexString(n[9:])) {
				return bad()
			}
			entry, e := recoveryPrivateEntry(root, n, dir, custody)
			if e != nil {
				return bad()
			}
			entry.Close()
			inv.ignored = append(inv.ignored, n)
			continue
		}
		matched++
		f, e := recoveryPrivateEntry(root, n, true, custody)
		if e != nil {
			return bad()
		}
		children, e := f.ReadDir(3)
		f.Close()
		if e != nil && e != io.EOF || len(children) > 2 {
			return bad()
		}
		dataSeen := false
		inv.rows = append(inv.rows, recoveryCopyRow{Name: n, Directory: true})
		for _, c := range children {
			if live() != nil {
				return bad()
			}
			switch c.Name() {
			case "data":
				dataSeen = true
			case "props.json":
				ref := n + "/props.json"
				metadata, e := recoveryPrivateEntry(root, ref, false, custody)
				if e != nil {
					return bad()
				}
				props, e := recoveryReadBounded(ctx, metadata, 1<<20)
				metadata.Close()
				if e != nil {
					return bad()
				}
				if _, e = decodePrivateDAVProperties(props); e != nil {
					return bad()
				}
				inv.rows = append(inv.rows, recoveryCopyRow{Name: ref, Size: int64(len(props)), SHA256: recoverySHA(props)})
			default:
				return bad()
			}
		}
		if !dataSeen {
			return bad()
		}
		base := n + "/data"
		var walk func(string, bool) error
		walk = func(p string, directory bool) error {
			if live() != nil {
				return ErrUnavailable
			}
			path := strings.TrimPrefix(p, base)
			if path != "" {
				if !validPath(path) {
					return ErrUnavailable
				}
				inv.review.Entries++
				if inv.review.Entries > limits.MaxEntries {
					return ErrCapacity
				}
			}
			f, e := recoveryPrivateEntry(root, p, directory, custody)
			if e != nil {
				return e
			}
			defer f.Close()
			info, e := f.Stat()
			if e != nil {
				return ErrUnavailable
			}
			stamp := info.ModTime()
			row := recoveryCopyRow{Name: p, Directory: directory, PreserveTime: true, ModifiedSeconds: stamp.Unix(), ModifiedNanos: stamp.Nanosecond()}
			if !directory {
				if info.Size() > limits.MaxFileBytes || info.Size() > limits.MaxTotalBytes-inv.review.Bytes {
					return ErrCapacity
				}
				row.Size = info.Size()
				h := sha256.New()
				n, e := io.Copy(h, io.LimitReader(&contextReader{ctx: ctx, r: f}, row.Size+1))
				if e != nil || n != row.Size {
					return ErrUnavailable
				}
				row.SHA256 = hex.EncodeToString(h.Sum(nil))
				inv.review.Bytes += row.Size
			}
			inv.rows = append(inv.rows, row)
			if directory {
				remaining := limits.MaxEntries - inv.review.Entries
				children, e := f.ReadDir(remaining + 1)
				if e != nil && e != io.EOF || len(children) > remaining {
					return ErrCapacity
				}
				sort.Slice(children, func(i, j int) bool { return children[i].Name() < children[j].Name() })
				for _, child := range children {
					if !child.IsDir() && !child.Type().IsRegular() {
						return ErrUnavailable
					}
					if e = walk(p+"/"+child.Name(), child.IsDir()); e != nil {
						return e
					}
				}
			}
			return nil
		}
		if e = walk(base, true); e != nil {
			return bad()
		}
	}
	if matched != len(known) {
		return bad()
	}
	inv.review.Skipped = len(inv.ignored)
	b, e := json.Marshal(struct {
		Version int
		Pin     string
		Rows    []recoveryCopyRow
		Skipped []string
	}{1, pin, inv.rows, inv.ignored})
	if e != nil {
		return bad()
	}
	inv.review.Digest = recoverySHA(b)
	return inv, nil
}

func writeRecoveryCopyFile(ctx context.Context, source, target *os.Root, row recoveryCopyRow, custody DescriptorCustody) error {
	in, e := recoveryPrivateEntry(source, row.Name, false, custody)
	if e != nil {
		return e
	}
	defer in.Close()
	out, e := target.OpenFile(row.Name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	if !custody(out, false) {
		out.Close()
		return ErrUnavailable
	}
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(out, h), io.LimitReader(&contextReader{ctx: ctx, r: in}, row.Size+1))
	if e != nil || n != row.Size || hex.EncodeToString(h.Sum(nil)) != row.SHA256 {
		out.Close()
		return ErrUnavailable
	}
	return errors.Join(restoreRecoveryTime(target, row), out.Sync(), out.Close())
}

func restoreRecoveryTime(root *os.Root, row recoveryCopyRow) error {
	if !row.PreserveTime {
		return nil
	}
	modified := time.Unix(row.ModifiedSeconds, int64(row.ModifiedNanos))
	return root.Chtimes(row.Name, modified, modified)
}
