package core

import (
	"bytes"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
)

const ordinaryFRPSelectionsFilename = "frp-ordinary-selections-v1.json"
const ordinaryFRPSelectionsMarker = "frp-ordinary-selections-v1.required"
const ordinaryFRPSelectionsMax = 16 << 10
const ordinaryFRPSelectionMarkerValue = "happy-frp-ordinary-selections-v1\n"

// OrdinaryFRPSelectionStore borrows the active gateway's data-directory
// lifetime lock. It is only used under the ordinary controller's mutex.
type OrdinaryFRPSelectionStore struct {
	root   *os.Root
	dir    string
	sum    [32]byte
	exists bool
	sealed bool
}

func OpenOrdinaryFRPSelectionStore(data string) (*OrdinaryFRPSelectionStore, []byte, error) {
	dir, err := filepath.Abs(data)
	if err != nil {
		return nil, nil, fail("frp_ordinary_config_storage_invalid")
	}
	root, err := openLocalPrivateInputRoot(dir)
	if err != nil {
		// A legacy install without any selection registry remains operable
		// exactly as before; editing is unavailable without private custody.
		_, marker := os.Lstat(filepath.Join(dir, ordinaryFRPSelectionsMarker))
		_, record := os.Lstat(filepath.Join(dir, ordinaryFRPSelectionsFilename))
		if os.IsNotExist(marker) && os.IsNotExist(record) {
			return nil, nil, nil
		}
		return nil, nil, fail("frp_ordinary_config_storage_invalid")
	}
	failRead := func() (*OrdinaryFRPSelectionStore, []byte, error) {
		_ = root.Close()
		return nil, nil, fail("frp_ordinary_config_storage_invalid")
	}
	marker, err := localRead(root, ordinaryFRPSelectionsMarker, len(ordinaryFRPSelectionMarkerValue))
	if err != nil || marker != nil && !bytes.Equal(marker, []byte(ordinaryFRPSelectionMarkerValue)) {
		return failRead()
	}
	raw, err := localRead(root, ordinaryFRPSelectionsFilename, ordinaryFRPSelectionsMax)
	if err != nil || (marker == nil) != (raw == nil) || raw != nil && len(raw) == 0 {
		return failRead()
	}
	return &OrdinaryFRPSelectionStore{root: root, dir: dir, sum: sha256.Sum256(raw), exists: raw != nil}, raw, nil
}

func (s *OrdinaryFRPSelectionStore) Close() error { return s.root.Close() }

func (s *OrdinaryFRPSelectionStore) validRoot() bool {
	live, err := openLocalPrivateInputRoot(s.dir)
	if err != nil {
		return false
	}
	defer live.Close()
	a, errA := live.Stat(".")
	b, errB := s.root.Stat(".")
	return errA == nil && errB == nil && os.SameFile(a, b)
}

func (s *OrdinaryFRPSelectionStore) create(name string, body []byte) error {
	f, err := s.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !localPrivateFile(f, info) {
		return fail("frp_ordinary_config_storage_invalid")
	}
	n, err := f.Write(body)
	if err != nil {
		return err
	}
	if n != len(body) {
		return io.ErrShortWrite
	}
	if err = f.Sync(); err != nil {
		return err
	}
	return f.Close()
}

// Save uses the existing private custody helpers and the same file-sync,
// rename and directory-sync order as access-log persistence. A failed update
// fences this store; publication may already have happened.
func (s *OrdinaryFRPSelectionStore) Save(body []byte) (err error) {
	bad := fail("frp_ordinary_config_storage_unknown")
	if s.sealed || len(body) == 0 || len(body) > ordinaryFRPSelectionsMax {
		return bad
	}
	defer func() {
		if err != nil {
			s.sealed = true
			err = bad
		}
	}()
	if !s.validRoot() {
		return bad
	}
	raw, e := localRead(s.root, ordinaryFRPSelectionsFilename, ordinaryFRPSelectionsMax)
	if e != nil || (raw != nil) != s.exists || sha256.Sum256(raw) != s.sum {
		return bad
	}
	marker, e := localRead(s.root, ordinaryFRPSelectionsMarker, len(ordinaryFRPSelectionMarkerValue))
	if e != nil || (marker != nil) != s.exists || marker != nil && !bytes.Equal(marker, []byte(ordinaryFRPSelectionMarkerValue)) {
		return bad
	}
	dir, e := s.root.Open(".")
	if e != nil {
		return bad
	}
	defer dir.Close()
	name := ".frp-selection-" + NewID()
	defer s.root.Remove(name)
	if e = s.create(name, body); e != nil {
		return bad
	}
	if !s.exists {
		// An interrupted first commit may not re-open as the legacy default.
		if e = s.create(ordinaryFRPSelectionsMarker, []byte(ordinaryFRPSelectionMarkerValue)); e != nil || dir.Sync() != nil {
			return bad
		}
	}
	if e = s.root.Rename(name, ordinaryFRPSelectionsFilename); e != nil || dir.Sync() != nil {
		return bad
	}
	s.sum, s.exists = sha256.Sum256(body), true
	return nil
}

// AdmitOrdinaryFRPSelection rechecks the enrolled current owner under the
// gateway lock at the bounded local save. No network or worker calls belong
// in the callback.
func (g *Gateway) AdmitOrdinaryFRPSelection(p Principal, publish func() error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if publish == nil || g.state.WriteBlocked || p.Role != "owner" || p.Scoped {
		return fail("forbidden")
	}
	if e := g.mcpOwnerLocked(p); e != nil {
		return e
	}
	return publish()
}
