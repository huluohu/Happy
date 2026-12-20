//go:build linux

package cloudstorage

import (
	"context"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func baiduVolatileContainerFilesystem() bool {
	if os.Geteuid() != 10001 || os.Getegid() != 10001 {
		return false
	}
	var tmp, root unix.Statfs_t
	return unix.Statfs("/tmp", &tmp) == nil && unix.Statfs("/", &root) == nil &&
		tmp.Type == unix.TMPFS_MAGIC && tmp.Fsid != root.Fsid && uint64(root.Flags)&unix.ST_RDONLY != 0 && uint64(tmp.Flags)&unix.ST_RDONLY == 0
}

func dialBaiduPrivateEndpoint(ctx context.Context, dir string, initial os.FileInfo) (net.Conn, error) {
	now, path, err := baiduRelayDir(dir)
	if err != nil || !os.SameFile(initial, now) {
		return nil, ErrProvider
	}
	st, err := os.Lstat(path)
	if err != nil || st.Mode()&os.ModeType != os.ModeSocket || st.Mode().Perm() != 0600 || !sameBaiduRelayUID(st) {
		return nil, ErrProvider
	}
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, ErrProvider
	}
	current, _, dirErr := baiduRelayDir(dir)
	leaf, leafErr := os.Lstat(path)
	ux, ok := conn.(*net.UnixConn)
	if dirErr != nil || leafErr != nil || !os.SameFile(initial, current) ||
		!os.SameFile(st, leaf) || leaf.Mode() != st.Mode() || !sameBaiduRelayUID(leaf) ||
		!ok || !baiduRelayPeer(ux) {
		_ = conn.Close()
		return nil, ErrProvider
	}
	return conn, nil
}

func SubmitBaiduContainerEnrollment(parent context.Context, input io.Reader, output io.Writer) error {
	if !baiduVolatileContainerFilesystem() || parent.Err() != nil {
		return ErrInvalid
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	raw, err := io.ReadAll(io.LimitReader(input, baiduEnrollmentLimit+1))
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > baiduEnrollmentLimit || ctx.Err() != nil {
		return ErrInvalid
	}
	initial, _, err := baiduRelayDir(baiduContainerEnrollmentDir)
	if err != nil {
		return ErrProvider
	}
	conn, err := dialBaiduPrivateEndpoint(ctx, baiduContainerEnrollmentDir, initial)
	if err != nil {
		return ErrProvider
	}
	defer conn.Close()
	due, _ := ctx.Deadline()
	if conn.SetDeadline(due) != nil || writeBaiduEnrollmentFrame(conn, raw) != nil {
		return ErrProvider
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	reply, err := io.ReadAll(io.LimitReader(conn, 10))
	if err != nil || ctx.Err() != nil || string(reply) != "staged\n" {
		return ErrProvider
	}
	_, err = io.WriteString(output, "staged\n")
	return err
}

func SubmitBaiduContainerCallback(parent context.Context, callback string, input io.Reader, output io.Writer) error {
	if !baiduVolatileContainerFilesystem() || parent.Err() != nil {
		return ErrInvalid
	}
	var reply string
	switch readBaiduContainerCallback(parent, callback, input) {
	case baiduCallbackReceived:
		reply = "received\n"
	case baiduCallbackDeclined:
		reply = "declined\n"
	case baiduCallbackInvalid:
		reply = "invalid\n"
	default:
		reply = "inactive\n"
	}
	_, err := io.WriteString(output, reply)
	return err
}

func SubmitBaiduContainerSyncEnrollment(parent context.Context, input io.ReadCloser, output io.Writer) error {
	if parent == nil || parent.Err() != nil || !baiduVolatileContainerFilesystem() {
		return ErrInvalid
	}
	initial, _, err := baiduRelayDir(baiduContainerSyncEnrollmentDir)
	if err != nil {
		return ErrProvider
	}
	c, err := dialBaiduPrivateEndpoint(parent, baiduContainerSyncEnrollmentDir, initial)
	if err != nil {
		return ErrProvider
	}
	return bridgeBaiduContainerSync(parent, c, input, output)
}
