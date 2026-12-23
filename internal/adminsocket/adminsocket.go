// Package adminsocket is the local custody channel between a running Happy
// and its command line. The service listens on a private socket in its data
// directory; the command line connects and asks, and the service performs.
// Whoever can reach the socket holds the machine, which is all a password
// reset on this machine needs to prove.
package adminsocket

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

type noopCloser struct{}

func (noopCloser) Close() error { return nil }

func closed() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}

func deadline() time.Time { return time.Now().Add(time.Minute) }

// dialLinked dials the target of the socket's link, for a data directory too
// deep to hold the socket itself.
func dialLinked(path string, timeout time.Duration) (net.Conn, error) {
	target, e := os.Readlink(path)
	if e != nil {
		return nil, e
	}
	return net.DialTimeout("unix", target, timeout)
}

const dialTimeout = 3 * time.Second

// SocketName is the socket file inside the data directory.
const SocketName = "happy-admin.sock"

const (
	protocolVersion = 1
	opResetPassword = "reset-password"
	maxRequestBytes = 8192
)

// Request is one newline-delimited JSON ask.
type Request struct {
	Version         int    `json:"version"`
	Op              string `json:"op"`
	Username        string `json:"username"`
	NewPassword     string `json:"newPassword"`
	ConfirmPassword string `json:"confirmPassword"`
}

// Reset is what the service does with an accepted ask, and names the member
// it changed; the ask may leave the name out when there is only one.
type Reset func(username, newPassword string) (string, error)

// Listener is the service side. Close stops accepting and removes the socket.
type Listener struct {
	closer io.Closer
	path   string
	// linked is the short path a too-long socket path was linked to, if any.
	linked string
	done   chan struct{}
	once   sync.Once
}

// Path is where the socket file lives.
func (l *Listener) Path() string { return l.path }

// Close stops the listener and removes the socket file, the link and the
// short directory a fallback bind added.
func (l *Listener) Close() error {
	var e error
	l.once.Do(func() {
		e = l.closer.Close()
		<-l.done
		if l.linked != "" {
			os.Remove(l.path)
			os.RemoveAll(l.linked)
		} else {
			os.Remove(l.path)
		}
	})
	return e
}

// Listen starts answering asks on a private socket in the data directory. On
// Windows there is no reset command, so there is nothing to listen with.
func Listen(directory string, reset Reset) (*Listener, error) {
	if reset == nil {
		return nil, errors.New("admin_socket_unavailable")
	}
	if runtime.GOOS == "windows" {
		return &Listener{closer: noopCloser{}, done: closed()}, nil
	}
	path := filepath.Join(directory, SocketName)
	if info, e := os.Lstat(path); e == nil {
		// A leftover socket of an earlier run, or the symlink of a fallback
		// bind, may be replaced; anything else at that name is not ours.
		if info.Mode()&(os.ModeSocket|os.ModeSymlink) == 0 {
			return nil, errors.New("admin_socket_path_taken")
		}
		if e = os.Remove(path); e != nil {
			return nil, errors.New("admin_socket_unavailable")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, errors.New("admin_socket_unavailable")
	}
	raw, e := net.Listen("unix", path)
	if e != nil {
		if len(path) <= maxSocketPath {
			return nil, errors.New("admin_socket_unavailable")
		}
		return bindShort(path, reset)
	}
	if e = os.Chmod(path, 0600); e != nil {
		raw.Close()
		return nil, errors.New("admin_socket_unavailable")
	}
	l := &Listener{closer: raw, path: path, done: make(chan struct{})}
	go l.accept(raw, reset)
	return l, nil
}

// maxSocketPath keeps clear of the 104-character limit the shortest of the
// supported systems applies to a unix socket path.
const maxSocketPath = 100

// bindShort binds in a short directory of its own and links the long path to
// the socket. The link is what Close removes; the short directory goes too.
func bindShort(long string, reset Reset) (*Listener, error) {
	sum := sha256.Sum256([]byte(long))
	short := filepath.Join("/tmp", fmt.Sprintf("happy-admin-%x", sum[:8]))
	if info, e := os.Lstat(short); e == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("admin_socket_unavailable")
		}
		if e = os.Remove(short); e != nil {
			return nil, errors.New("admin_socket_unavailable")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, errors.New("admin_socket_unavailable")
	}
	if e := os.MkdirAll(filepath.Dir(short), 0700); e != nil {
		return nil, errors.New("admin_socket_unavailable")
	}
	raw, e := net.Listen("unix", short)
	if e != nil {
		return nil, errors.New("admin_socket_unavailable")
	}
	if e = os.Chmod(short, 0600); e != nil {
		raw.Close()
		return nil, errors.New("admin_socket_unavailable")
	}
	if e = os.Symlink(short, long); e != nil {
		raw.Close()
		return nil, errors.New("admin_socket_unavailable")
	}
	l := &Listener{closer: raw, path: long, linked: short, done: make(chan struct{})}
	go l.accept(raw, reset)
	return l, nil
}

func (l *Listener) accept(raw net.Listener, reset Reset) {
	defer close(l.done)
	for {
		conn, e := raw.Accept()
		if e != nil {
			return
		}
		go l.answer(conn, reset)
	}
}

// answer reads one ask, performs it and replies once. The connection is not
// reused: one ask, one answer. The protocol is one line, so the ask is read
// as a line — decoding the stream directly would wait for more bytes on an
// empty or whitespace-only line until the deadline.
func (l *Listener) answer(conn net.Conn, reset Reset) {
	defer conn.Close()
	conn.SetDeadline(deadline())
	reply := func(code string) {
		if code == "" {
			fmt.Fprintln(conn, `{"ok":true}`)
			return
		}
		raw, _ := json.Marshal(struct {
			Code string `json:"code"`
		}{code})
		fmt.Fprintln(conn, string(raw))
	}
	line, e := bufio.NewReaderSize(io.LimitReader(conn, maxRequestBytes+1), 512).ReadString('\n')
	if e != nil || len(line) > maxRequestBytes {
		reply("invalid_input")
		return
	}
	var request Request
	if json.Unmarshal([]byte(line), &request) != nil {
		reply("invalid_input")
		return
	}
	if request.Version != protocolVersion || request.Op != opResetPassword || request.ConfirmPassword != request.NewPassword {
		reply("invalid_input")
		return
	}
	name, e := reset(request.Username, request.NewPassword)
	if e != nil {
		reply(e.Error())
		return
	}
	raw, _ := json.Marshal(struct {
		OK       bool   `json:"ok"`
		Username string `json:"username"`
	}{true, name})
	fmt.Fprintln(conn, string(raw))
}

// Call sends one ask to the service and reports the member it changed. A
// connect failure says the service is not running rather than why.
func Call(directory string, username, newPassword string) (string, error) {
	if runtime.GOOS == "windows" {
		return "", errors.New("admin_socket_unsupported")
	}
	// The data directory's path is the socket's name — a link when the
	// directory was too deep to bind there. Dial it directly; a connect
	// failure falls back to the link's own short target.
	direct := filepath.Join(directory, SocketName)
	conn, e := net.DialTimeout("unix", direct, dialTimeout)
	if e != nil {
		var linked error
		conn, linked = dialLinked(direct, dialTimeout)
		if linked != nil {
			return "", errors.New("admin_socket_unavailable")
		}
	}
	defer conn.Close()
	conn.SetDeadline(deadline())
	raw, e := json.Marshal(Request{Version: protocolVersion, Op: opResetPassword, Username: username, NewPassword: newPassword, ConfirmPassword: newPassword})
	if e != nil {
		return "", errors.New("admin_socket_unavailable")
	}
	if _, e = fmt.Fprintln(conn, string(raw)); e != nil {
		return "", errors.New("admin_socket_unavailable")
	}
	line, e := bufio.NewReaderSize(io.LimitReader(conn, maxRequestBytes+1), 512).ReadString('\n')
	if e != nil {
		return "", errors.New("admin_socket_unavailable")
	}
	var reply struct {
		OK       bool   `json:"ok"`
		Code     string `json:"code"`
		Username string `json:"username"`
	}
	if json.Unmarshal([]byte(line), &reply) != nil {
		return "", errors.New("admin_socket_unavailable")
	}
	if reply.OK {
		return reply.Username, nil
	}
	if reply.Code == "" {
		return "", errors.New("outcome_unknown")
	}
	return "", errors.New(reply.Code)
}
