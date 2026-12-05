package core

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
)

// IPDBFileInspection reports only structure; success confirms the supplied
// byte digest but says nothing about origin, age, or dataset license.
type IPDBFileInspection struct {
	Format string `json:"format"`
	Family int    `json:"family"`
	Bytes  int    `json:"bytes"`
}

// VerifyLocalIPDatabase checks an explicit private copy without opening any
// Happy store, creating a plan, looking up addresses, or keeping the bytes.
func VerifyLocalIPDatabase(path, expectedSHA256 string) (IPDBFileInspection, error) {
	var report IPDBFileInspection
	var expected [32]byte
	if len(expectedSHA256) != sha256.Size*2 {
		return report, fail("ipdb_verify_usage")
	}
	n, err := hex.Decode(expected[:], []byte(expectedSHA256))
	if err != nil || n != sha256.Size || hex.EncodeToString(expected[:]) != expectedSHA256 {
		return report, fail("ipdb_verify_usage")
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		return report, fail("ipdb_verify_unavailable")
	}
	root, err := openLocalPrivateInputRoot(filepath.Dir(path))
	if err != nil {
		return report, fail("ipdb_verify_unavailable")
	}
	defer root.Close()
	name := filepath.Base(path)
	before, err := root.Lstat(name)
	if err != nil {
		return report, fail("ipdb_verify_unavailable")
	}
	// Reuse the established same-owner 0600 regular single-link and
	// no-follow descriptor checks. Hash and parse the same frozen byte slice.
	raw, err := localRead(root, name, ipdbMaxBytes)
	defer clear(raw)
	if err != nil || raw == nil {
		return report, fail("ipdb_verify_unavailable")
	}
	after, err := root.Lstat(name)
	if err != nil || !os.SameFile(before, after) || !before.Mode().IsRegular() ||
		before.Mode() != after.Mode() || before.Size() != after.Size() ||
		int64(len(raw)) != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return report, fail("ipdb_verify_unavailable")
	}
	if sha256.Sum256(raw) != expected {
		return report, fail("ipdb_verify_checksum_mismatch")
	}
	db, err := parseIPDatabase(raw)
	if err != nil {
		return report, fail("ipdb_verify_incompatible")
	}
	defer clear(db.data)
	return IPDBFileInspection{Format: db.info.Format, Family: db.info.Family, Bytes: db.info.Bytes}, nil
}
