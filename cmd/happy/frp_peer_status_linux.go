//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"happy.local/happy/internal/core"
)

type frpPeerReporter struct {
	root *os.Root
	lock *os.File
	peer frpPeer
}

func openFRPPeerReporter(p frpPeer) (*frpPeerReporter, error) {
	if p.statusDir == "" {
		return nil, nil
	}
	bad := errors.New("frp_peer_status_unavailable")
	root, err := core.OpenFRPPeerStatusRoot(p.statusDir)
	if err != nil {
		return nil, bad
	}
	entry := p.role + ".lock"
	lock, err := root.OpenFile(entry, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		root.Close()
		return nil, bad
	}
	failure := func() (*frpPeerReporter, error) { lock.Close(); root.Close(); return nil, bad }
	info, err := lock.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() != 0 {
		return failure()
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 ||
		unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return failure()
	}
	current, err := root.Lstat(entry)
	if err != nil || !os.SameFile(info, current) {
		return failure()
	}
	view := &frpPeerReporter{root: root, lock: lock, peer: p}
	if err := core.PublishFRPPeerStatus(root, p.role, "starting", time.Now()); err != nil {
		return failure()
	}
	return view, nil
}

func (r *frpPeerReporter) close() {
	if r != nil {
		r.lock.Close()
		r.root.Close()
	}
}

func (r *frpPeerReporter) status(state string) {
	if r != nil {
		_ = core.PublishFRPPeerStatus(r.root, r.peer.role, state, time.Now())
	}
}

func (r *frpPeerReporter) observe(ctx context.Context) {
	if r == nil {
		return
	}
	if r.peer.probeSHA == "" {
		r.status("running")
		return
	}
	state := "probe-failed"
	if frpPeerProbe(ctx, r.peer.visitor, r.peer.probeSHA) {
		state = "probe-match"
	}
	if ctx.Err() == nil {
		r.status(state)
	}
}

func frpPeerProbe(ctx context.Context, port int, exactSHA string) bool {
	// Fixed local route only. No caller URL, credentials, redirects, request
	// body, environment proxy, keep-alive, or decompression.
	transport := &http.Transport{
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 4096,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 450 * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://127.0.0.1:"+strconv.Itoa(port)+"/.well-known/happy-frp-readiness", nil)
	if err != nil {
		return false
	}
	req.Header.Set("Accept-Encoding", "identity")
	res, err := client.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Encoding") != "" {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 2049))
	if err != nil || len(raw) == 0 || len(raw) > 2048 {
		return false
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]) == exactSHA
}
