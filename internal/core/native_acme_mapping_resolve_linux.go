//go:build linux

package core

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"time"
)

// ResolveNativeACMEMappedPair reads one current manifest and verifies the
// selected generation under the invoking owner's mapping directory. It
// neither writes to the mapping nor performs a network request.
func ResolveNativeACMEMappedPair(directory, expectedHost string) (NativeACMEMappedPair, error) {
	bad := func() (NativeACMEMappedPair, error) {
		return NativeACMEMappedPair{}, fail("tls_map_unavailable")
	}
	if expectedHost == "" || !filepath.IsAbs(directory) || directory == "/" || filepath.Clean(directory) != directory {
		return bad()
	}
	root, err := openLocalPrivateInputRoot(directory)
	if err != nil {
		return bad()
	}
	defer root.Close()

	raw, err := localRead(root, "current.json", 512)
	var index nativeACMEMapIndex
	if err != nil || strictObject(raw, map[string]bool{
		"version": true, "host": true, "leafSHA256": true, "pair": true,
	}, &index) != nil || index.Version != 1 || index.Host != expectedHost ||
		!frontendHex(index.Leaf, 32) || index.Pair != "pair-"+index.Leaf {
		return bad()
	}

	named, err := root.Lstat(index.Pair)
	if err != nil || !named.IsDir() || named.Mode().Perm() != 0700 {
		return bad()
	}
	uid, have := localOwner(named)
	if !have || uid != uint64(os.Geteuid()) {
		return bad()
	}
	generation, err := root.OpenRoot(index.Pair)
	if err != nil {
		return bad()
	}
	defer generation.Close()
	fd, err := generation.Open(".")
	if err != nil {
		return bad()
	}
	defer fd.Close()
	actual, err := fd.Stat()
	if err != nil || !os.SameFile(named, actual) || actual.Mode().Perm() != 0700 || !localDescriptorACL(fd) {
		return bad()
	}

	public, err := localRead(generation, "fullchain.pem", certificateMaxBytes)
	if err != nil {
		return bad()
	}
	chain, err := parsePublicCertificates(public)
	if err != nil || certificateHash(chain[0].Raw) != index.Leaf {
		return bad()
	}
	// Validate consistency and current validity, not consumer trust. Consumers
	// must verify their own live TLS endpoint using an independently trusted CA.
	if _, _, err := managementTLSChain(chain, expectedHost, time.Now()); err != nil {
		return bad()
	}
	key, err := localRead(generation, "privkey.pem", 16<<10)
	defer clear(key)
	if err != nil {
		return bad()
	}
	if _, err := tls.X509KeyPair(public, key); err != nil {
		return bad()
	}

	// Do not emit paths if the named root or selected generation was replaced
	// while inspecting. Rotation alone leaves both directories unchanged.
	mapped, err := os.Lstat(directory)
	opened, rootErr := root.Stat(".")
	selected, selectedErr := root.Lstat(index.Pair)
	if err != nil || rootErr != nil || selectedErr != nil ||
		!mapped.IsDir() || mapped.Mode().Perm() != 0700 || !os.SameFile(mapped, opened) ||
		!selected.IsDir() || selected.Mode().Perm() != 0700 || !os.SameFile(selected, actual) {
		return bad()
	}
	return NativeACMEMappedPair{
		Host: index.Host, LeafSHA256: index.Leaf,
		Fullchain:  filepath.Join(directory, index.Pair, "fullchain.pem"),
		PrivateKey: filepath.Join(directory, index.Pair, "privkey.pem"),
	}, nil
}
