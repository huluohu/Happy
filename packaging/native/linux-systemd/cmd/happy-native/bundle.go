package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"

	"happy.local/happy/packaging/native/linux-systemd/internal/native"
)

type bundleResult struct {
	Operation      string `json:"operation"`
	Status         string `json:"status"`
	Code           string `json:"code"`
	ArchiveSHA256  string `json:"archiveSHA256"`
	ManifestSHA256 string `json:"manifestSHA256"`
}

// Only build-owned inputs/outputs are touched. This path never constructs a
// ControllerHost, executes an input binary, or grants compatibility authority.
func runBundle(c command, w io.Writer) int {
	result := bundleResult{Operation: "bundle", Status: "refused"}
	emit := func(code int, reason string) int {
		result.Code = reason
		if code == 5 {
			result.Status = "unknown"
		}
		if e := json.NewEncoder(w).Encode(result); e != nil {
			return 5
		}
		return code
	}
	// Refuse special files before opening: a FIFO must not turn a bounded JSON
	// input into an unbounded wait. Recheck descriptor and named identity around
	// decoding; symlinks, replacement and size/mtime/mode drift are not inputs.
	before, e := os.Lstat(c.Inventory)
	if e != nil || !before.Mode().IsRegular() || before.Size() < 0 || before.Size() > 16<<20 {
		return emit(2, "inventory_invalid")
	}
	inFile, e := os.Open(c.Inventory)
	if e != nil {
		return emit(2, "inventory_unreadable")
	}
	same := func(info os.FileInfo) bool {
		return info != nil && os.SameFile(before, info) && before.Size() == info.Size() && before.Mode() == info.Mode() && before.ModTime().Equal(info.ModTime())
	}
	opened, e := inFile.Stat()
	if e != nil || !same(opened) {
		inFile.Close()
		return emit(2, "inventory_changed")
	}
	in, e := native.ReadInventory(inFile)
	after, statErr := inFile.Stat()
	named, nameErr := os.Lstat(c.Inventory)
	closeErr := inFile.Close()
	if e != nil || statErr != nil || nameErr != nil || closeErr != nil || !same(after) || !same(named) {
		return emit(2, "inventory_invalid")
	}
	directory := filepath.Dir(c.Out)
	// A same-directory temporary archive prevents partial output publication.
	// Link is an atomic no-replace publication, including for a dangling symlink.
	f, e := os.CreateTemp(directory, ".happy-bundle-*")
	if e != nil {
		return emit(3, "bundle_output_unavailable")
	}
	temporary := f.Name()
	identity, e := f.Stat()
	if e != nil {
		f.Close()
		return emit(5, "bundle_output_unknown")
	}
	discard := func() error {
		current, err := os.Lstat(temporary)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if !os.SameFile(identity, current) {
			return os.ErrInvalid
		}
		return os.Remove(temporary)
	}
	fail := func(code int, reason string) int {
		f.Close()
		if discard() != nil {
			return emit(5, "bundle_cleanup_unknown")
		}
		return emit(code, reason)
	}
	hash := sha256.New()
	if _, e = native.BuildBundle(in, c.ReleaseID, c.ReleaseSequence, io.MultiWriter(f, hash)); e != nil {
		return fail(2, "bundle_input_invalid")
	}
	result.ArchiveSHA256 = hex.EncodeToString(hash.Sum(nil))
	if e = f.Sync(); e != nil {
		return fail(5, "bundle_output_unknown")
	}
	verified, e := native.VerifyBundle(f, result.ArchiveSHA256)
	if e != nil {
		return fail(2, "bundle_verification_failed")
	}
	result.ManifestSHA256 = verified.ManifestSHA256
	if e = f.Close(); e != nil {
		return fail(5, "bundle_output_unknown")
	}
	if e = os.Link(temporary, c.Out); e != nil {
		return fail(3, "bundle_output_exists_or_unavailable")
	}
	if e = discard(); e != nil {
		return emit(5, "bundle_cleanup_unknown")
	}
	parent, e := os.Open(directory)
	if e != nil {
		return emit(5, "bundle_publication_unknown")
	}
	e = parent.Sync()
	closeErr = parent.Close()
	if e != nil || closeErr != nil {
		return emit(5, "bundle_publication_unknown")
	}
	result.Status = "built"
	return emit(0, "")
}
