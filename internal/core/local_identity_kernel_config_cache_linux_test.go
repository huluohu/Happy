//go:build linux

package core

import (
	"bytes"
	"io"
	"strings"
	"sync"
	"testing"
)

func TestLinuxKernelConfigMemoAvoidsDecodeAfterFreshRead(t *testing.T) {
	var c linuxKernelConfigParseCache
	valid := linuxProofGzip(linuxProofConfig)
	calls := 0
	decode := func(b []byte) (linuxTmpfsACLProof, error) {
		calls++
		if !c.mu.TryLock() {
			t.Fatal("decode held memo mutex")
		}
		c.mu.Unlock()
		return parseLinuxTmpfsACLProofBytes(b)
	}
	for i := 0; i < 2; i++ {
		r := bytes.NewReader(valid)
		p, e := c.parse(r, decode)
		if e != nil || !p.TmpfsACLAbsent || r.Len() != 0 {
			t.Fatalf("fresh read/proof failed: remaining=%d proof=%+v error=%v", r.Len(), p, e)
		}
	}
	if calls != 1 {
		t.Fatalf("identical fully reread payload decoded %d times; want 1", calls)
	}
}

func TestLinuxKernelConfigMemoWarmReadGuards(t *testing.T) {
	var c linuxKernelConfigParseCache
	valid := linuxProofGzip(linuxProofConfig)
	calls := 0
	decode := func(b []byte) (linuxTmpfsACLProof, error) { calls++; return parseLinuxTmpfsACLProofBytes(b) }
	if _, e := c.parse(bytes.NewReader(valid), decode); e != nil {
		t.Fatal(e)
	}
	bounded := &linuxProofBoundedSource{}
	for name, r := range map[string]io.Reader{
		"read-error-after-valid": io.MultiReader(bytes.NewReader(valid), linuxProofFailingReader{}),
		"oversize-after-valid":   io.MultiReader(bytes.NewReader(valid), bounded),
	} {
		t.Run(name, func(t *testing.T) {
			p, e := c.parse(r, decode)
			if e == nil || p.TmpfsACLAbsent {
				t.Fatal("warm success bypassed fresh read guard")
			}
			if calls != 1 {
				t.Fatalf("decoder reached before read/limit guard: decodes=%d", calls)
			}
		})
	}
	if bounded.count+len(valid) != linuxKernelConfigCompressedLimit+1 {
		t.Fatalf("fresh oversized source not bounded: %d", bounded.count)
	}
}

func TestLinuxKernelConfigMemoExactBytesAndPositiveOnly(t *testing.T) {
	var c linuxKernelConfigParseCache
	valid := linuxProofGzip(linuxProofConfig)
	crc := bytes.Clone(valid)
	crc[len(crc)-8] ^= 1
	cases := map[string][]byte{
		"trailing": append(bytes.Clone(valid), 0), "concatenated": append(bytes.Clone(valid), valid...),
		"truncated": valid[:len(valid)-1], "crc": crc,
		"compiled-in": linuxProofGzip(strings.ReplaceAll(linuxProofConfig, "# CONFIG_TMPFS_POSIX_ACL is not set", "CONFIG_TMPFS_POSIX_ACL=y")),
		"duplicate":   linuxProofGzip(linuxProofConfig + "CONFIG_TMPFS=y\n"),
		"conflict":    linuxProofGzip(linuxProofConfig + "CONFIG_TMPFS_POSIX_ACL=y\n"),
		"malformed":   linuxProofGzip(linuxProofConfig + "CONFIG_BROKEN\n"),
	}
	calls := 0
	decode := func(b []byte) (linuxTmpfsACLProof, error) { calls++; return parseLinuxTmpfsACLProofBytes(b) }
	if _, e := c.parse(bytes.NewReader(valid), decode); e != nil {
		t.Fatal(e)
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			for i := 0; i < 2; i++ {
				p, e := c.parse(bytes.NewReader(b), decode)
				if e == nil || p.TmpfsACLAbsent {
					t.Fatal("different/invalid bytes borrowed success")
				}
			}
		})
	}
	if _, e := c.parse(bytes.NewReader(valid), decode); e != nil {
		t.Fatal(e)
	}
	if calls != 1+2*len(cases) {
		t.Fatalf("positive was evicted by errors or errors were memoized: decodes=%d", calls)
	}
}

func TestLinuxKernelConfigMemoDetachedSingleEntry(t *testing.T) {
	var c linuxKernelConfigParseCache
	valid := linuxProofGzip(linuxProofConfig)
	other := linuxProofGzip(linuxProofConfig + "CONFIG_OTHER=y\n")
	var alias []byte
	calls := 0
	decode := func(b []byte) (linuxTmpfsACLProof, error) { calls++; alias = b; return parseLinuxTmpfsACLProofBytes(b) }
	if _, e := c.parse(bytes.NewReader(valid), decode); e != nil {
		t.Fatal(e)
	}
	alias[len(alias)-8] ^= 1
	if _, e := c.parse(bytes.NewReader(valid), decode); e != nil {
		t.Fatal(e)
	}
	if calls != 1 {
		t.Fatalf("retained key aliases decoder input: calls=%d", calls)
	}
	if _, e := c.parse(bytes.NewReader(other), decode); e != nil {
		t.Fatal(e)
	}
	if _, e := c.parse(bytes.NewReader(valid), decode); e != nil {
		t.Fatal(e)
	}
	if len(c.compressed) > linuxKernelConfigCompressedLimit || !bytes.Equal(c.compressed, valid) {
		t.Fatal("entry not bounded/replaced")
	}
	if calls != 3 {
		t.Fatalf("not a single replacing entry: calls=%d", calls)
	}
}

func TestLinuxKernelConfigMemoConcurrentMixed(t *testing.T) {
	var c linuxKernelConfigParseCache
	payloads := [][]byte{linuxProofGzip(linuxProofConfig), linuxProofGzip(linuxProofConfig + "CONFIG_OTHER=y\n"), linuxProofGzip(strings.ReplaceAll(linuxProofConfig, "# CONFIG_TMPFS_POSIX_ACL is not set", "CONFIG_TMPFS_POSIX_ACL=y"))}
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				n := (worker + i) % len(payloads)
				p, e := c.parse(bytes.NewReader(payloads[n]), parseLinuxTmpfsACLProofBytes)
				if (e == nil && p.TmpfsACLAbsent) != (n < 2) {
					t.Errorf("mixed payload %d cross-authorized: %+v %v", n, p, e)
				}
			}
		}(worker)
	}
	wg.Wait()
}

func TestLinuxKernelConfigMemoDoesNotStoreUnprovenResult(t *testing.T) {
	var c linuxKernelConfigParseCache
	calls := 0
	decode := func([]byte) (linuxTmpfsACLProof, error) { calls++; return linuxTmpfsACLProof{}, nil }
	for i := 0; i < 2; i++ {
		c.parse(bytes.NewReader([]byte("unproven")), decode)
	}
	if calls != 2 || c.proof.TmpfsACLAbsent || len(c.compressed) != 0 {
		t.Fatal("unproven result memoized")
	}
}
