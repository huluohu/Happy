//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

var qdkNonce = regexp.MustCompile("^[0-9a-f]{32}$")

const qdkBridgeFormat = "happy-qdk-control-v1"
const qdkControlFD = 3

type qdkChannel struct {
	fd       int
	uid, gid uint32
}

func openQDKChannel(fd, uid, gid int) (*qdkChannel, error) {
	if fd < 3 || uid <= 0 || gid <= 0 || uid != os.Geteuid() || gid != os.Getegid() {
		return nil, errors.New("explicit nonroot QDK channel actor required")
	}
	kind, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	peer, pErr := unix.Getpeername(fd)
	_, isUnix := peer.(*unix.SockaddrUnix)
	creator, credErr := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || kind != unix.SOCK_SEQPACKET || pErr != nil || !isUnix || credErr != nil ||
		creator == nil || creator.Pid <= 0 || creator.Uid != uint32(uid) || creator.Gid != uint32(gid) {
		return nil, errors.New("private QDK socketpair unavailable or not created by the reviewed actor")
	}
	unix.CloseOnExec(fd)
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PASSCRED, 1); err != nil {
		return nil, errors.New("QDK credential transport unavailable")
	}
	return &qdkChannel{fd: fd, uid: uint32(uid), gid: uint32(gid)}, nil
}

func (c *qdkChannel) Close() error { return unix.Close(c.fd) }

func (c *qdkChannel) send(data string) error {
	n, err := unix.SendmsgN(c.fd, []byte(data), nil, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
	if err != nil || n != len(data) {
		return errors.New("QDK action transport not confirmed")
	}
	return nil
}

func (c *qdkChannel) receive(timeout int) (string, error) {
	wait := timeout
	deadline := time.Now().Add(time.Duration(timeout) * time.Millisecond)
	resume := func() bool {
		if timeout < 0 {
			return true
		}
		left := time.Until(deadline)
		if left <= 0 {
			return false
		}
		wait = int((left + time.Millisecond - 1) / time.Millisecond)
		return true
	}
	poll := []unix.PollFd{{Fd: int32(c.fd), Events: unix.POLLIN}}
	var data [256]byte
	control := make([]byte, unix.CmsgSpace(unix.SizeofUcred))
	var size, cs, flags int
	for {
		n, err := unix.Poll(poll, wait)
		// Linux does not restart poll after a signal. Resume only the
		// receive wait, within its original budget; never resend an action.
		if err == unix.EINTR && resume() {
			continue
		}
		if err != nil || n != 1 || poll[0].Revents&unix.POLLIN == 0 {
			return "", errors.New("QDK local action receipt unavailable")
		}
		size, cs, flags, _, err = unix.Recvmsg(c.fd, data[:], control, unix.MSG_DONTWAIT)
		if err == unix.EINTR && resume() {
			continue
		}
		if err != nil || size == 0 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
			return "", errors.New("QDK local action frame missing or invalid")
		}
		break
	}
	messages, err := unix.ParseSocketControlMessage(control[:cs])
	if err != nil || len(messages) != 1 {
		return "", errors.New("exact QDK peer credentials required")
	}
	peer, err := unix.ParseUnixCredentials(&messages[0])
	if err != nil || peer == nil || peer.Pid <= 0 || peer.Uid != c.uid || peer.Gid != c.gid {
		return "", errors.New("QDK action came from a different actor")
	}
	return string(data[:size]), nil
}

func qdkAction(op string) bool {
	switch op {
	case "start", "stop", "restart", "status", "remove":
		return true
	}
	return false
}

func (c *qdkChannel) call(operation, actorPin, reviewPin string) int {
	if !(qdkAction(operation) || operation == "quit") || !shaRE.MatchString(actorPin) || !shaRE.MatchString(reviewPin) {
		return 1
	}
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return 1
	}
	nonce := hex.EncodeToString(token[:])
	if err := c.send(strings.Join([]string{qdkBridgeFormat, nonce, actorPin, reviewPin, operation}, " ")); err != nil {
		return 1
	}
	raw, err := c.receive(20000)
	if err != nil {
		return 1
	}
	frame := strings.Split(raw, " ")
	if len(frame) != 3 || frame[0] != qdkBridgeFormat || frame[1] != nonce {
		return 1
	}
	switch frame[2] {
	case "0":
		return 0
	case "3":
		if operation == "status" {
			return 3
		}
	}
	return 1
}

var errQDKBridgeQuit = errors.New("QDK local supervisor quit")

func (c *qdkChannel) serveOne(worker *retainedQNAPWorker, actorPin, reviewPin string, prepare qnapPrepareCommand) error {
	raw, err := c.receive(-1)
	if err != nil {
		return err
	}
	frame := strings.Split(raw, " ")
	if len(frame) != 5 || frame[0] != qdkBridgeFormat || !qdkNonce.MatchString(frame[1]) {
		return errors.New("malformed QDK local control frame")
	}
	result := "1"
	quit := false
	if frame[2] == actorPin && frame[3] == reviewPin {
		if frame[4] == "quit" {
			state, err := worker.status()
			quit = err == nil && state == qnapWorkerStopped
			if quit {
				result = "0"
			}
		} else if qdkAction(frame[4]) {
			var release func()
			code := worker.dispatch(context.Background(), []string{frame[4]}, func() (*exec.Cmd, error) {
				cmd, cleanup, err := prepare()
				release = cleanup
				return cmd, err
			})
			if release != nil {
				release()
			}
			switch code {
			case 0:
				result = "0"
			case 3:
				result = "3"
			}
		}
	}
	if err := c.send(qdkBridgeFormat + " " + frame[1] + " " + result); err != nil {
		return err
	}
	if quit {
		return errQDKBridgeQuit
	}
	return nil
}

func qdkClient(args []string) int {
	if len(args) != 6 || !canonical(args[0]) {
		return 1
	}
	p, err := selectSupervisorPlan(args[1:5], func(p plan) error {
		paths := [3]string{p.Identity.Roots[0].Path, p.Identity.Roots[1].Path, p.Identity.Roots[2].Path}
		who, err := identity(paths)
		if err != nil || who != p.Identity || paths[0] != args[0] {
			return errors.New("QDK action does not belong to the reviewed package roots")
		}
		return nil
	})
	if err != nil {
		return 1
	}
	channel, err := openQDKChannel(qdkControlFD, p.Identity.UID, p.Identity.GID)
	if err != nil {
		return 1
	}
	defer channel.Close()
	return channel.call(args[5], args[2], args[4])
}
