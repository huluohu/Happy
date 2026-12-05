package cloudstorage

import (
	"crypto/sha256"
	"encoding/hex"
)

// dropboxContentHash is separate from the whole-file SHA-256 sent to Happy's
// browser. Dropbox hashes the concatenation of raw per-block digests.
func dropboxContentHash(data []byte) string {
	const blockSize = 4 * 1024 * 1024
	h := sha256.New()
	for len(data) > 0 {
		n := min(len(data), blockSize)
		part := sha256.Sum256(data[:n])
		h.Write(part[:])
		data = data[n:]
	}
	return hex.EncodeToString(h.Sum(nil))
}
