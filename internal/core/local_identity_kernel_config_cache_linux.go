//go:build linux

package core

import (
	"bytes"
	"errors"
	"io"
	"sync"
)

// This is only a memo of a deterministic parse, never of source provenance or
// permission. The caller must still revalidate its held descriptors on a hit.
// A single detached key bounds retained configuration bytes to 256 KiB.
type linuxKernelConfigParseCache struct {
	mu         sync.Mutex
	compressed []byte
	proof      linuxTmpfsACLProof
}

var linuxKernelConfigParseMemo linuxKernelConfigParseCache

// decode is a per-call constituent seam, not retained state or a global hook.
// Production always supplies the fixed strict parser; tests use local caches.
func (c *linuxKernelConfigParseCache) parse(r io.Reader, decode func([]byte) (linuxTmpfsACLProof, error)) (linuxTmpfsACLProof, error) {
	compressed, e := io.ReadAll(io.LimitReader(r, linuxKernelConfigCompressedLimit+1))
	if e != nil {
		return linuxTmpfsACLProof{}, errors.New("kernel_config_read")
	}
	if len(compressed) > linuxKernelConfigCompressedLimit {
		return linuxTmpfsACLProof{}, errors.New("kernel_config_compressed_limit")
	}
	c.mu.Lock()
	if c.proof.TmpfsACLAbsent && bytes.Equal(c.compressed, compressed) {
		proof := c.proof
		c.mu.Unlock()
		return proof, nil
	}
	c.mu.Unlock()
	// No I/O or decode under the memo mutex; concurrent cold misses may repeat.
	proof, e := decode(compressed)
	if e == nil && proof.TmpfsACLAbsent {
		c.mu.Lock()
		c.compressed = bytes.Clone(compressed)
		c.proof = proof
		c.mu.Unlock()
	}
	return proof, e
}
