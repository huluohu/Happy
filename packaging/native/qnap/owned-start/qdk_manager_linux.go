//go:build linux

package main

import (
	"errors"
	"io"
	"os"
	"os/signal"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// A separately trusted, already constrained actor manager creates the pair.
// SO_PEERCRED on a socketpair identifies its creator. Do not accept a named
// listener, even an abstract name containing NUL: the converted Go address
// alone does not expose the original length of such a name.
func managerSocket(fd int) bool {
	creator, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || creator == nil || creator.Pid <= 1 || int(creator.Pid) != os.Getppid() {
		return false
	}
	for _, op := range []uintptr{unix.SYS_GETSOCKNAME, unix.SYS_GETPEERNAME} {
		var addr unix.RawSockaddrUnix
		size := uint32(unix.SizeofSockaddrUnix)
		_, _, errno := unix.Syscall(op, uintptr(fd), uintptr(unsafe.Pointer(&addr)), uintptr(unsafe.Pointer(&size)))
		if errno != 0 || addr.Family != unix.AF_UNIX || size != uint32(unsafe.Offsetof(addr.Path)) {
			return false
		}
	}
	return true
}

func openQDKManagerChannel() (*qdkChannel, error) {
	uid, gid := os.Geteuid(), os.Getegid()
	if liveCustody(uid, gid) != nil || !managerSocket(qdkControlFD) {
		return nil, errors.New("inherited anonymous package-actor channel required")
	}
	return openQDKChannel(qdkControlFD, uid, gid)
}

func runQDKManager(args []string, output io.Writer) error {
	signal.Ignore(syscall.SIGPIPE)
	// Reject unconfigured vendor invocations before trying to claim a slot.
	ch, err := openQDKManagerChannel()
	if err != nil {
		return err
	}
	defer ch.Close()
	return withQNAPLocalSupervisor(args, func(worker *retainedQNAPWorker, prepare qnapPrepareCommand, restartPreflight func() error) error {
		return serveQDKManager(ch, args[1], args[3], output, worker, prepare, restartPreflight)
	})
}

func serveQDKManager(ch *qdkChannel, actorPin, reviewPin string, output io.Writer,
	worker *retainedQNAPWorker, prepare qnapPrepareCommand, restartPreflight func() error) error {
	if restartPreflight == nil {
		return errors.New("QDK manager restart authorization unavailable")
	}
	worker.restartPreflight = restartPreflight
	// Readiness refers only to the credential-checked control channel. The
	// manager must not issue a callback until SO_PASSCRED is armed here.
	const ready = "ready\n"
	if n, err := io.WriteString(output, ready); err != nil || n != len(ready) {
		return errors.New("QDK manager readiness receipt unavailable")
	}
	for {
		err := ch.serveOne(worker, actorPin, reviewPin, prepare)
		if err == errQDKBridgeQuit {
			// The outer supervisor still has to release the stopped slot.
			return nil
		}
		if err != nil {
			return err
		}
	}
}
