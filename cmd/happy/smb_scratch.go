package main

import (
	"bytes"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"

	filesystem "github.com/go-filesystems/interface"
)

const (
	smbScratchFileLimit  = 1 << 20
	smbScratchTotalLimit = 8 << 20
	smbScratchEntries    = 32
)

const smbScratchAlphabet = `A-Za-z0-9\x{3400}-\x{4DBF}\x{4E00}-\x{9FFF}`

var smbScratchName = regexp.MustCompile(`^[` + smbScratchAlphabet + `][` + smbScratchAlphabet + `._ -]{0,63}$`)
var smbScratchDevice = regexp.MustCompile(`^(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])$`)

// smbScratch is a bounded flat namespace. By default it lives only in RAM;
// a separate opt-in workspace can supply an owner-private snapshot backend.
type smbScratchDisk interface {
	Save(map[string][]byte) error
	Close() error
}
type smbScratch struct {
	smbLocalSnapshot // links and subdirectories remain denied.
	mu               sync.Mutex
	rows             map[string]*smbScratchEntry
	size             int
	next             uint64
	closed           bool
	renameEnabled    bool // initialized before publishing a persistent, serialized share.
	disk             smbScratchDisk
}

type smbScratchEntry struct {
	name    string
	id      uint64
	data    []byte
	opens   int
	deleted bool
}

func newSMBScratch() *smbScratch {
	return &smbScratch{rows: make(map[string]*smbScratchEntry), next: 2}
}

func scratchKey(p string) (string, string, error) {
	name, ok := strings.CutPrefix(p, "/")
	if !ok || len(name) > 64*3 || !smbScratchName.MatchString(name) ||
		strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return "", "", os.ErrInvalid
	}
	key := strings.ToUpper(name)
	base, _, _ := strings.Cut(key, ".")
	if smbScratchDevice.MatchString(strings.TrimRight(base, " ")) {
		return "", "", os.ErrInvalid
	}
	return key, name, nil
}

func (s *smbScratch) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	for _, row := range s.rows {
		clear(row.data)
	}
	clear(s.rows)
	s.size = 0
	if s.disk != nil {
		return s.disk.Close()
	}
	return nil
}

func (s *smbScratch) ListDir(p string) ([]filesystem.DirEntry, error) {
	if p != "/" {
		return nil, os.ErrNotExist
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, os.ErrClosed
	}
	out := make([]filesystem.DirEntry, 0, len(s.rows))
	for _, row := range s.rows {
		out = append(out, filesystem.NewDirEntry(row.id, row.name, 1))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

func (s *smbScratch) Stat(p string) (filesystem.Stat, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, os.ErrClosed
	}
	if p == "/" {
		return filesystem.NewStat(0o040700, 0, 1), nil
	}
	key, _, err := scratchKey(p)
	if err != nil {
		return nil, os.ErrNotExist
	}
	row := s.rows[key]
	if row == nil {
		return nil, os.ErrNotExist
	}
	return filesystem.NewStat(0o100600, uint64(len(row.data)), row.id), nil
}

func (s *smbScratch) ReadFile(p string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, os.ErrClosed
	}
	key, _, err := scratchKey(p)
	if err != nil || s.rows[key] == nil {
		return nil, os.ErrNotExist
	}
	return bytes.Clone(s.rows[key].data), nil
}

func (s *smbScratch) WriteFile(p string, data []byte, _ os.FileMode) error {
	key, name, err := scratchKey(p)
	if err != nil {
		return os.ErrPermission
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return os.ErrClosed
	}
	row := s.rows[key]
	if row == nil {
		if len(s.rows) >= smbScratchEntries {
			return syscall.ENOSPC
		}
		row = &smbScratchEntry{name: name, id: s.next}
	}
	if !s.fits(row, len(data)) {
		return syscall.ENOSPC
	}
	next := bytes.Clone(data)
	if err := s.commit(row, next, false); err != nil {
		return err
	}
	if s.rows[key] == nil {
		s.next++
		s.rows[key] = row
	}
	return nil
}

func (s *smbScratch) DeleteFile(p string) error {
	key, _, err := scratchKey(p)
	if err != nil {
		return os.ErrPermission
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return os.ErrClosed
	}
	row := s.rows[key]
	if row == nil {
		return os.ErrNotExist
	}
	if err := s.commit(row, nil, true); err != nil {
		return err
	}
	row.deleted = true
	delete(s.rows, key)
	return nil
}

// The opt-in is bound to an already-open durable workspace, never RAM or a
// read-only snapshot. Call only before sharing the workspace.
func (s *smbScratch) allowWorkbenchRename() {
	s.renameEnabled = s.disk != nil
}

func (s *smbScratch) Rename(from, to string) error {
	oldKey, _, fromErr := scratchKey(from)
	newKey, name, toErr := scratchKey(to)
	if fromErr != nil || toErr != nil {
		return os.ErrPermission
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.renameEnabled || s.disk == nil {
		return os.ErrPermission
	}
	if s.closed {
		return os.ErrClosed
	}
	row := s.rows[oldKey]
	if row == nil {
		return os.ErrNotExist
	}
	// Decline when another open handle may still address the old pathname.
	// The server also uses a single connection/inflight slot for this mode.
	if row.opens > 1 {
		return syscall.EBUSY
	}
	if previous := s.rows[newKey]; previous != nil && previous != row {
		return os.ErrExist
	}
	if row.name == name {
		return nil
	}
	entries := make(map[string][]byte, len(s.rows))
	for _, current := range s.rows {
		if current != row {
			entries[current.name] = current.data
		}
	}
	entries[name] = row.data
	if err := s.disk.Save(entries); err != nil {
		return err
	}
	delete(s.rows, oldKey)
	row.name = name
	s.rows[newKey] = row
	return nil
}

func (s *smbScratch) fits(row *smbScratchEntry, next int) bool {
	return next >= 0 && next <= smbScratchFileLimit && s.size-len(row.data)+next <= smbScratchTotalLimit
}

// commit only changes the visible view after any persistent write is confirmed.
func (s *smbScratch) commit(row *smbScratchEntry, data []byte, remove bool) error {
	if s.disk != nil {
		rows := make(map[string][]byte, len(s.rows)+1)
		for _, current := range s.rows {
			if current != row {
				rows[current.name] = current.data
			}
		}
		if !remove {
			rows[row.name] = data
		}
		if err := s.disk.Save(rows); err != nil {
			clear(data)
			return err
		}
	}
	s.size += len(data) - len(row.data)
	clear(row.data)
	row.data = data
	return nil
}

func (s *smbScratch) OpenFile(p string) (filesystem.File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, os.ErrClosed
	}
	key, _, err := scratchKey(p)
	if err != nil || s.rows[key] == nil {
		return nil, os.ErrNotExist
	}
	row := s.rows[key]
	row.opens++
	return &smbScratchHandle{store: s, row: row}, nil
}

type smbScratchHandle struct {
	store  *smbScratch
	row    *smbScratchEntry
	closed bool // guarded by store.mu
}

func (h *smbScratchHandle) live() bool { return !h.closed && !h.store.closed && !h.row.deleted }
func (h *smbScratchHandle) Close() error {
	h.store.mu.Lock()
	defer h.store.mu.Unlock()
	if !h.closed {
		h.closed = true
		h.row.opens--
	}
	return nil
}
func (h *smbScratchHandle) Size() int64 {
	h.store.mu.Lock()
	defer h.store.mu.Unlock()
	if !h.live() {
		return 0
	}
	return int64(len(h.row.data))
}
func (h *smbScratchHandle) ReadAt(target []byte, offset int64) (int, error) {
	h.store.mu.Lock()
	defer h.store.mu.Unlock()
	if !h.live() {
		return 0, os.ErrClosed
	}
	if offset < 0 {
		return 0, os.ErrInvalid
	}
	if offset >= int64(len(h.row.data)) {
		return 0, io.EOF
	}
	n := copy(target, h.row.data[offset:])
	if n < len(target) {
		return n, io.EOF
	}
	return n, nil
}
func (h *smbScratchHandle) WriteAt(data []byte, offset int64) (int, error) {
	h.store.mu.Lock()
	defer h.store.mu.Unlock()
	if !h.live() {
		return 0, os.ErrClosed
	}
	if offset < 0 || offset > int64(len(h.row.data)) {
		return 0, os.ErrInvalid
	}
	if len(data) > smbScratchFileLimit || offset > int64(smbScratchFileLimit-len(data)) {
		return 0, syscall.ENOSPC
	}
	next := max(len(h.row.data), int(offset)+len(data))
	if !h.store.fits(h.row, next) {
		return 0, syscall.ENOSPC
	}
	replacement := make([]byte, next)
	copy(replacement, h.row.data)
	copy(replacement[offset:], data)
	if err := h.store.commit(h.row, replacement, false); err != nil {
		return 0, err
	}
	return len(data), nil
}
func (h *smbScratchHandle) Truncate(next int64) error {
	h.store.mu.Lock()
	defer h.store.mu.Unlock()
	if !h.live() {
		return os.ErrClosed
	}
	if next < 0 {
		return os.ErrInvalid
	}
	if next > smbScratchFileLimit || !h.store.fits(h.row, int(next)) {
		return syscall.ENOSPC
	}
	if int(next) == len(h.row.data) {
		return nil
	}
	replacement := make([]byte, int(next))
	copy(replacement, h.row.data)
	return h.store.commit(h.row, replacement, false)
}
func (h *smbScratchHandle) Sync() error {
	h.store.mu.Lock()
	defer h.store.mu.Unlock()
	if !h.live() {
		return os.ErrClosed
	}
	// Persistent mutations are already synchronized before returning.
	return nil
}

var _ filesystem.Opener = (*smbScratch)(nil)
var _ filesystem.WritableFile = (*smbScratchHandle)(nil)
