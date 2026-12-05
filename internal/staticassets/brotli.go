package staticassets

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"regexp"
	"strings"
)

const brotliDir = privateDir + "/brotli-entry"
const maxEntryBytes = 8 << 20

var fingerprintEntry = regexp.MustCompile(`^assets/index-[A-Za-z0-9_-]{8}\.js$`)

type brotliPair struct {
	name string
	size int64
}

// Validate the single build-generated manifest and its exact pair once at New.
// The only production source is immutable embedded assets, never a disk/root
// selected by an operator. No runtime decoding/compression or request hashing.
func loadBrotli(assets fs.FS) brotliPair {
	f, err := assets.Open(brotliDir + "/manifest")
	if err != nil {
		return brotliPair{}
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 200 {
		return brotliPair{}
	}
	raw, err := io.ReadAll(io.LimitReader(f, 201))
	if err != nil || int64(len(raw)) != info.Size() {
		return brotliPair{}
	}
	fields := strings.Split(string(raw), "\n")
	if len(fields) != 4 || fields[3] != "" || !fingerprintEntry.MatchString(fields[0]) ||
		len(fields[1]) != 64 || len(fields[2]) != 64 {
		return brotliPair{}
	}
	size := matchBuildDigest(assets, fields[0], fields[1], maxEntryBytes)
	if size <= 1 {
		return brotliPair{}
	}
	packed := matchBuildDigest(assets, brotliPath(fields[0]), fields[2], size-1)
	if packed <= 0 {
		return brotliPair{}
	}
	return brotliPair{fields[0], packed}
}

func brotliPath(name string) string { return brotliDir + "/" + name + ".br" }

func matchBuildDigest(assets fs.FS, name, digest string, limit int64) int64 {
	f, err := assets.Open(name)
	if err != nil {
		return 0
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit {
		return 0
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, limit+1))
	if err != nil || n != info.Size() || hex.EncodeToString(hash.Sum(nil)) != digest {
		return 0
	}
	return n
}

func brotliReader(f fs.File, size int64) (io.ReadSeeker, bool) {
	read, ok := f.(io.ReadSeeker)
	if !ok {
		return nil, false
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		return nil, false
	}
	return read, true
}
