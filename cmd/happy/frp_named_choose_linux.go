//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"happy.local/happy/internal/frpingress"
)

const frpNamedChooseCommand = "frp-named-choose"

var errNamedChooserUnconfirmed = errors.New("frp_named_manifest_publication_unconfirmed_inspect_without_retry")

func namedOfflineDirectory(root *os.Root) (*os.File, error) {
	dir, e := root.Open(".")
	if e != nil {
		return nil, errNamedRelayBinding
	}
	st, e := dir.Stat()
	if e == nil && st.IsDir() && st.Mode().Perm() == 0700 {
		meta, ok := st.Sys().(*syscall.Stat_t)
		if ok && meta.Uid == uint32(os.Geteuid()) && unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) == nil {
			return dir, nil
		}
	}
	dir.Close()
	return nil, errNamedRelayBinding
}

func chooseNamedPort(s string) (int, bool) {
	port, e := strconv.Atoi(s)
	return port, e == nil && port >= 1024 && port <= 65535 && strconv.Itoa(port) == s
}

func namedManifestAbsent(root *os.Root) bool {
	_, e := root.Lstat(frpNamedManifest)
	return os.IsNotExist(e) && frpingress.NamedRetirementUninitialized(root)
}

// Publishes only one already validated artifact. The second profile/ledger
// check runs after writing the private temp file, immediately before commit.
func publishNamedManifest(ctx context.Context, root *os.Root, dir *os.File, raw []byte, before func() error, syncDir func() error) error {
	if ctx.Err() != nil {
		return errNamedRelayBinding
	}
	name := ".frp-named-manifest-" + rand.Text()
	f, e := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return errNamedRelayBinding
	}
	committed := false
	defer func() {
		if !committed {
			_ = root.Remove(name)
		}
	}()
	st, e := f.Stat()
	if e == nil {
		meta, ok := st.Sys().(*syscall.Stat_t)
		if !ok || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || meta.Uid != uint32(os.Geteuid()) || meta.Nlink != 1 {
			e = errNamedRelayBinding
		}
	}
	if e == nil {
		_, e = f.Write(raw)
	}
	if e == nil {
		e = f.Sync()
	}
	if closeErr := f.Close(); e == nil {
		e = closeErr
	}
	if e != nil || before() != nil || ctx.Err() != nil {
		return errNamedRelayBinding
	}
	fd := int(dir.Fd())
	if unix.Renameat2(fd, name, fd, frpNamedManifest, unix.RENAME_NOREPLACE) != nil {
		return errNamedRelayBinding
	}
	committed = true
	if syncDir() != nil {
		return errNamedChooserUnconfirmed
	}
	return nil
}

func chooseNamedManifest(ctx context.Context, root *os.Root, seed namedFRPManifest, managementPort int, binary, digest string) ([]byte, error) {
	c := &namedBootWorkers{root: root, cfg: &namedBootConfig{}}
	local := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	cfg := c.cfg
	cfg.Listener = netip.AddrPortFrom(local, seed.ListenPort)
	for i, path := range frpNamedProfiles {
		w := &managedFRPVisitor{
			ctx: ctx, root: root, binary: binary, digest: digest, managementPort: managementPort,
			role: "relay", file: path, state: "stopped",
		}
		p, e := w.read()
		if e != nil || p == nil || p.RelayPort < 1024 || p.RelayPort > 65535 {
			return nil, errNamedRelayBinding
		}
		w.profile = p
		c.workers[i] = w
		raw, e := json.Marshal(p)
		if e != nil {
			return nil, errNamedRelayBinding
		}
		sum := sha256.Sum256(raw)
		clear(raw)
		seed.Services[i].ProfileSHA256 = hex.EncodeToString(sum[:])
		seed.Services[i].Port = uint16(p.RelayPort)
		slot := &cfg.Binding.Services[i]
		_, _ = hex.Decode(slot.ID[:], []byte(seed.Services[i].ID))
		slot.Route = frpingress.Route{Host: seed.Services[i].Host, Backend: netip.AddrPortFrom(local, uint16(p.RelayPort))}
	}
	raw, e := json.Marshal(seed)
	if e != nil {
		return nil, errNamedRelayBinding
	}
	cfg.Binding.Generation = sha256.Sum256(append([]byte("happy:frp:named-config:v1\x00"), raw...))
	if !namedPortsPermit(cfg, managementPort) || cfg.Listener == cfg.Binding.Services[0].Route.Backend || cfg.Listener == cfg.Binding.Services[1].Route.Backend {
		return nil, errNamedRelayBinding
	}
	if _, e := checkNamedManagedPair(ctx, cfg.Binding, c.workers[0], c.workers[1]); e != nil {
		return nil, errNamedRelayBinding
	}
	if e := c.validateLivePKI(time.Now(), [2]bool{}); e != nil {
		return nil, errNamedRelayBinding
	}
	return raw, nil
}

func runFRPNamedChoose(ctx context.Context, args []string, out io.Writer) error {
	if len(args) != 11 || (args[0] != "preview" && args[0] != "write") ||
		args[1] != "--data" || args[3] != "--management-port" || args[5] != "--listen-port" ||
		args[7] != "--host-a" || args[9] != "--host-b" || !filepath.IsAbs(args[2]) ||
		filepath.Clean(args[2]) != args[2] || args[2] == "/" || os.Geteuid() == 0 ||
		!frpingress.ValidRouteHost(args[8]) || !frpingress.ValidRouteHost(args[10]) {
		return errNamedRelayBinding
	}
	management, ok := chooseNamedPort(args[4])
	listen, allowed := chooseNamedPort(args[6])
	if !ok || !allowed || listen == management {
		return errNamedRelayBinding
	}
	st, e := os.Lstat(args[2])
	if e != nil || !st.IsDir() {
		return errNamedRelayBinding
	}
	root, e := os.OpenRoot(args[2])
	if e != nil {
		return errNamedRelayBinding
	}
	defer root.Close()
	dir, e := namedOfflineDirectory(root)
	if e != nil {
		return e
	}
	defer dir.Close()
	opened, e := dir.Stat()
	if e != nil || !os.SameFile(st, opened) || !namedManifestAbsent(root) || ctx.Err() != nil {
		return errNamedRelayBinding
	}
	binary := managedFRPRelayBinary
	digest := managedFRPPackageDigest(binary)
	if digest == "" {
		return errNamedRelayBinding
	}
	var seed namedFRPManifest
	seed.Version, seed.ListenPort = 1, uint16(listen)
	seed.Services[0].Host, seed.Services[1].Host = args[8], args[10]
	var key [32]byte
	for _, dst := range []*string{&seed.Generation, &seed.Services[0].ID, &seed.Services[1].ID} {
		_, _ = rand.Read(key[:])
		*dst = hex.EncodeToString(key[:])
	}
	defer clear(key[:])
	raw, e := chooseNamedManifest(ctx, root, seed, management, binary, digest)
	if e != nil {
		return e
	}
	if args[0] == "preview" {
		// Only public route identity, no generated IDs, hashes or secrets.
		_, e = fmt.Fprintf(out, "{\"status\":\"preview_only\",\"listener\":\"127.0.0.1:%d\",\"hostA\":%q,\"hostB\":%q}\n", listen, args[8], args[10])
		return e
	}
	e = publishNamedManifest(ctx, root, dir, raw, func() error {
		if !namedManifestAbsent(root) {
			return errNamedRelayBinding
		}
		fresh, e := chooseNamedManifest(ctx, root, seed, management, binary, digest)
		if e != nil || !bytes.Equal(raw, fresh) || managedFRPPackageDigest(binary) != digest {
			return errNamedRelayBinding
		}
		return nil
	}, dir.Sync)
	if e != nil {
		return e
	}
	_, e = fmt.Fprintln(out, `{"status":"manifest_written_not_initialized_or_started"}`)
	return e
}
