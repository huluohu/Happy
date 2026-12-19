//go:build linux

package cloudstorage

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func baiduRelayDir(dir string) (os.FileInfo, string, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || os.Geteuid() == 0 {
		return nil, "", ErrInvalid
	}
	clean, err := filepath.EvalSymlinks(dir)
	if err != nil || clean != dir {
		return nil, "", ErrInvalid
	}
	p := filepath.Join(dir, "oauth.sock")
	if len(p) > 100 {
		return nil, "", ErrInvalid
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !sameBaiduRelayUID(st) {
		return nil, "", ErrInvalid
	}
	return st, p, nil
}

func validBaiduRelayDir(dir string) bool {
	_, _, err := baiduRelayDir(dir)
	return err == nil
}

func sameBaiduRelayUID(st os.FileInfo) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && sys.Uid == uint32(os.Geteuid())
}

func baiduRelayPeer(conn syscall.Conn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var peer *unix.Ucred
	if raw.Control(func(fd uintptr) { peer, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }) != nil {
		return false
	}
	return peer != nil && peer.Uid == uint32(os.Geteuid())
}

type baiduPeerListener struct{ *net.UnixListener }

func (l baiduPeerListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		if baiduRelayPeer(conn) {
			return conn, nil
		}
		_ = conn.Close()
	}
}

// The directory belongs exclusively to the service UID. A persistent advisory
// lock serializes cooperating app processes without treating an old PID or
// pathname as proof of a live listener. Never remove the lock file.
func lockBaiduRelayDirectory(dir string) (*os.File, error) {
	path := filepath.Join(dir, "oauth.lock")
	fd, err := unix.Open(path, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, ErrProvider
	}
	f := os.NewFile(uintptr(fd), path)
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
		}
	}()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !sameBaiduRelayUID(st) {
		return nil, ErrProvider
	}
	sys, valid := st.Sys().(*syscall.Stat_t)
	if !valid || sys.Nlink != 1 || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return nil, ErrProvider
	}
	live, err := os.Lstat(path)
	if err != nil || !os.SameFile(st, live) {
		return nil, ErrProvider
	}
	ok = true
	return f, nil
}

type baiduLockedListener struct {
	net.Listener
	lock     *os.File
	once     sync.Once
	closeErr error
}

func (l *baiduLockedListener) Close() error {
	l.once.Do(func() {
		l.closeErr = l.Listener.Close()
		if err := l.lock.Close(); l.closeErr == nil {
			l.closeErr = err
		}
	})
	return l.closeErr
}

func removeStaleBaiduSocket(dir, path string, original os.FileInfo) error {
	before, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || before.Mode()&os.ModeType != os.ModeSocket || before.Mode().Perm() != 0600 || !sameBaiduRelayUID(before) {
		return ErrProvider
	}
	conn, err := net.DialTimeout("unix", path, 250*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return ErrProvider
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return ErrProvider
	}
	dirNow, _, err := baiduRelayDir(dir)
	if err != nil || !os.SameFile(original, dirNow) {
		return ErrProvider
	}
	now, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, now) || now.Mode() != before.Mode() || !sameBaiduRelayUID(now) {
		return ErrProvider
	}
	if err = os.Remove(path); err != nil {
		return ErrProvider
	}
	return nil
}

func openBaiduRelaySocket(dir string) (net.Listener, error) {
	before, p, err := baiduRelayDir(dir)
	if err != nil {
		return nil, err
	}
	lock, err := lockBaiduRelayDirectory(dir)
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = lock.Close()
		}
	}()
	current, _, err := baiduRelayDir(dir)
	if err != nil || !os.SameFile(before, current) || removeStaleBaiduSocket(dir, p, before) != nil {
		return nil, ErrProvider
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: p, Net: "unix"})
	if err != nil {
		return nil, ErrProvider
	}
	after, _, err := baiduRelayDir(dir)
	if err != nil || !os.SameFile(before, after) || os.Chmod(p, 0600) != nil {
		_ = l.Close()
		return nil, ErrProvider
	}
	committed = true
	return &baiduLockedListener{Listener: baiduPeerListener{l}, lock: lock}, nil
}

// RunBaiduCallbackRelay is a Linux host helper, not a general-purpose proxy.
// Only the registered IPv4 loopback callback is routed to the owner's socket.
func RunBaiduCallbackRelay(ctx context.Context, dir, rawCallback string) error {
	cb, bind, err := fixedBaiduLoopback(rawCallback)
	original, socket, de := baiduRelayDir(dir)
	if err != nil || de != nil || cb.Hostname() != "127.0.0.1" {
		return ErrInvalid
	}
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", bind)
	if err != nil {
		return ErrProvider
	}
	transport := &http.Transport{
		DisableKeepAlives: true, ResponseHeaderTimeout: 2 * time.Second, MaxResponseHeaderBytes: 8192,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			now, _, err := baiduRelayDir(dir)
			if err != nil || !os.SameFile(original, now) {
				return nil, ErrProvider
			}
			st, err := os.Lstat(socket)
			if err != nil || st.Mode()&os.ModeType != os.ModeSocket || st.Mode().Perm() != 0600 || !sameBaiduRelayUID(st) {
				return nil, ErrProvider
			}
			c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", socket)
			if err != nil {
				return nil, ErrProvider
			}
			ux, ok := c.(*net.UnixConn)
			if !ok || !baiduRelayPeer(ux) {
				_ = c.Close()
				return nil, ErrProvider
			}
			return c, nil
		},
	}
	defer transport.CloseIdleConnections()
	srv := &http.Server{ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10}
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !baiduCallbackRequest(r, cb) || !baiduCallbackLoopback(r.RemoteAddr) {
			writeBaiduCallbackMessage(w, r, http.StatusBadRequest, baiduCallbackInvalid)
			return
		}
		op, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()
		dest := &url.URL{Scheme: "http", Host: cb.Host, Path: cb.Path, RawQuery: r.URL.RawQuery}
		out, err := http.NewRequestWithContext(op, http.MethodGet, dest.String(), nil)
		if err != nil {
			writeBaiduCallbackMessage(w, r, http.StatusBadRequest, baiduCallbackInvalid)
			return
		}
		out.Header.Set("User-Agent", "")
		result, err := transport.RoundTrip(out)
		if err != nil {
			writeBaiduCallbackMessage(w, r, http.StatusServiceUnavailable, baiduCallbackInactive)
			return
		}
		defer result.Body.Close()
		// The internal endpoint communicates denial/callback results with a
		// fixed response; no browser cookies, upstream headers or redirects.
		switch result.StatusCode {
		case http.StatusOK:
			writeBaiduCallbackMessage(w, r, http.StatusOK, baiduCallbackReceived)
		case http.StatusForbidden:
			writeBaiduCallbackMessage(w, r, http.StatusOK, baiduCallbackDeclined)
		default:
			writeBaiduCallbackMessage(w, r, http.StatusBadRequest, baiduCallbackInvalid)
		}
	})
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	defer l.Close()
	err = srv.Serve(l)
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return ErrProvider
}
