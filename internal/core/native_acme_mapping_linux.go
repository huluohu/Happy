//go:build linux

package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

type nativeACMEMapIndex struct {
	Version int    `json:"version"`
	Host    string `json:"host"`
	Leaf    string `json:"leafSHA256"`
	Pair    string `json:"pair"`
}

// Both files are immutable before the index changes. A consumer must read
// current.json once and keep its generation for both opens.
func publishNativeACMEPair(ctx context.Context, dir, source, host, baseline string, active *ManagementTLS, allowed func() bool) error {
	bad := func() error { return fail("frontend_acme_mapping_refused") }
	if ctx.Err() != nil || !allowed() {
		return bad()
	}
	active.mu.RLock()
	wanted, inputHash, valid := active.leaf, active.last, !active.closed && time.Now().Before(active.expiry)
	active.mu.RUnlock()
	if !valid {
		return bad()
	}
	raw, err := readLocalPrivateInput(source, 96<<10)
	defer clear(raw)
	if err != nil || sha256.Sum256(raw) != inputHash {
		return bad()
	}
	cert, key, chain, err := managementTLSMaterial(raw, host)
	defer clear(key)
	if err != nil || sha256.Sum256(chain[0].Raw) != wanted {
		return bad()
	}
	if _, err = tls.X509KeyPair(cert, key); err != nil {
		return bad()
	}
	root, err := openLocalPrivateInputRoot(dir)
	if err != nil {
		return bad()
	}
	defer root.Close()
	rootDir, err := root.Open(".")
	if err != nil {
		return bad()
	}
	defer rootDir.Close()
	file, err := root.OpenFile("mapping.lock", os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return bad()
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !localPrivateFile(file, info) || info.Size() != 0 ||
		unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return bad()
	}
	syncDir := func(name string) bool {
		d, err := root.Open(name)
		if err != nil {
			return false
		}
		defer d.Close()
		return d.Sync() == nil
	}
	write := func(name string, data []byte) bool {
		f, e := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY|unix.O_NOFOLLOW, 0600)
		if e != nil {
			return false
		}
		n, err := f.Write(data)
		ok := err == nil && n == len(data) && f.Sync() == nil
		return f.Close() == nil && ok
	}
	readPair := func(index nativeACMEMapIndex) ([]byte, []byte, bool) {
		i, e := root.Lstat(index.Pair)
		if e != nil || !i.IsDir() || i.Mode().Perm() != 0700 {
			return nil, nil, false
		}
		uid, have := localOwner(i)
		if !have || uid != uint64(os.Geteuid()) {
			return nil, nil, false
		}
		c, e := localRead(root, index.Pair+"/fullchain.pem", 96<<10)
		k, ke := localRead(root, index.Pair+"/privkey.pem", 16<<10)
		bundle, pairErr := tls.X509KeyPair(c, k)
		if e != nil || ke != nil || pairErr != nil {
			clear(k)
			return nil, nil, false
		}
		leaf, e := x509.ParseCertificate(bundle.Certificate[0])
		if e != nil || leaf.VerifyHostname(host) != nil || certificateHash(leaf.Raw) != index.Leaf {
			clear(k)
			return nil, nil, false
		}
		return c, k, true
	}
	rootCurrent := func() bool {
		lockInfo, lockErr := root.Lstat("mapping.lock")
		pathInfo, statErr := os.Stat(dir)
		rootInfo, rootErr := root.Stat(".")
		return lockErr == nil && os.SameFile(lockInfo, info) && statErr == nil && rootErr == nil &&
			os.SameFile(pathInfo, rootInfo) && rootInfo.Mode().Perm() == 0700 && ctx.Err() == nil && allowed()
	}
	activeMatches := func() bool {
		return !active.closed && active.leaf == wanted && active.last == inputHash && time.Now().Before(active.expiry)
	}
	activeLeaf := hex.EncodeToString(wanted[:])
	index := nativeACMEMapIndex{1, host, activeLeaf, "pair-" + activeLeaf}
	current, err := localRead(root, "current.json", 512)
	if err != nil {
		return bad()
	}
	if current != nil {
		var old nativeACMEMapIndex
		if strictObject(current, map[string]bool{"version": true, "host": true, "leafSHA256": true, "pair": true}, &old) != nil ||
			old.Version != 1 || old.Host != host || !frontendHex(old.Leaf, 32) || old.Pair != "pair-"+old.Leaf ||
			(old.Leaf != baseline && old.Leaf != activeLeaf) {
			return bad()
		}
		c, k, ok := readPair(old)
		if !ok {
			return bad()
		}
		exact := bytes.Equal(c, cert) && bytes.Equal(k, key)
		clear(k)
		if old.Leaf == activeLeaf {
			if !exact || !rootCurrent() {
				return bad()
			}
			active.mu.RLock()
			defer active.mu.RUnlock()
			if !activeMatches() {
				return bad()
			}
			if !syncDir(".") {
				return fail("frontend_acme_mapping_durability_unknown")
			}
			return nil
		}
	}
	if _, err = root.Lstat(index.Pair); os.IsNotExist(err) {
		stage := ".pair-" + rand.Text()
		if root.Mkdir(stage, 0700) != nil {
			return bad()
		}
		defer root.Remove(stage)
		defer root.Remove(stage + "/fullchain.pem")
		defer root.Remove(stage + "/privkey.pem")
		if !write(stage+"/fullchain.pem", cert) || !write(stage+"/privkey.pem", key) || !syncDir(stage) ||
			unix.Renameat2(int(rootDir.Fd()), stage, int(rootDir.Fd()), index.Pair, unix.RENAME_NOREPLACE) != nil || !syncDir(".") {
			return bad()
		}
	} else if err != nil {
		return bad()
	}
	// A previous uncertain attempt may have left a complete inactive generation.
	c, k, ok := readPair(index)
	exact := ok && bytes.Equal(c, cert) && bytes.Equal(k, key)
	clear(k)
	if !exact {
		return bad()
	}
	next, _ := json.Marshal(index)
	stagedIndex := ".index-" + rand.Text()
	defer root.Remove(stagedIndex)
	if !write(stagedIndex, append(next, '\n')) {
		return bad()
	}
	if !rootCurrent() {
		return bad()
	}
	active.mu.RLock()
	if !activeMatches() || root.Rename(stagedIndex, "current.json") != nil {
		active.mu.RUnlock()
		return bad()
	}
	active.mu.RUnlock()
	if !syncDir(".") {
		return fail("frontend_acme_mapping_durability_unknown")
	}
	return nil
}
