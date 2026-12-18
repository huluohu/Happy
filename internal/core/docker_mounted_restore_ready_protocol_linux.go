//go:build linux

package core

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
)

const dockerMountedReadyMagic = "HPV9R001"

type mountedReadyScope struct {
	// Source-intent, created, imported, completed, original target CID, archive,
	// projected app state, original registration, original mounted index.
	pins [9][32]byte
	// Target application, target media, original application, original media.
	keys [4]coldRestoreRootKey
}

// This private pipe protocol is not a substitute for checking the Engine:
// the caller must own both pipes and verify the exact helper plus the original
// stopped target on every checkpoint. In particular, no EOF implies approval.
func serveMountedReadyProtocol(ctx context.Context, in io.Reader, out io.Writer,
	operation func(mountedReadyScope, func([32]byte) bool, func([32]byte) bool) ([32]byte, error)) error {
	refused := fail("docker_mounted_restore_ready_refused")
	if ctx == nil || ctx.Err() != nil || in == nil || out == nil || operation == nil {
		return refused
	}
	var frame [8 + 9*32 + 4*16]byte
	if _, err := io.ReadFull(in, frame[:]); err != nil || string(frame[:8]) != dockerMountedReadyMagic {
		return refused
	}
	var scope mountedReadyScope
	for i := range scope.pins {
		scope.pins[i] = [32]byte(frame[8+i*32 : 8+(i+1)*32])
		if scope.pins[i] == ([32]byte{}) {
			return refused
		}
	}
	for i := range scope.keys {
		at := 8 + 9*32 + 16*i
		k := coldRestoreRootKey{binary.BigEndian.Uint64(frame[at:]), binary.BigEndian.Uint64(frame[at+8:])}
		if k.device == 0 || k.inode == 0 {
			return refused
		}
		for _, prior := range scope.keys[:i] {
			if k == prior {
				return refused
			}
		}
		scope.keys[i] = k
	}
	if scope.keys[0].device == scope.keys[1].device {
		return refused
	}
	checks := 0
	alive, observed, postObservation := true, false, false
	var recorded [32]byte
	write := func(data []byte) bool {
		n, err := out.Write(data)
		return err == nil && n == len(data)
	}
	exchange := func(kind byte, digest [32]byte) bool {
		if !alive || ctx.Err() != nil || checks >= 256 {
			alive = false
			return false
		}
		checks++
		length := 33
		if kind == 'O' {
			if observed || digest == ([32]byte{}) {
				alive = false
				return false
			}
			length += 32
		}
		var message [65]byte
		message[0] = kind
		if _, err := rand.Read(message[1:33]); err != nil {
			alive = false
			return false
		}
		copy(message[33:], digest[:])
		var ack, want [33]byte
		want[0] = 'A'
		copy(want[1:], message[1:33])
		if !write(message[:length]) {
			alive = false
			return false
		}
		if _, err := io.ReadFull(in, ack[:]); err != nil || ack != want || ctx.Err() != nil {
			alive = false
			return false
		}
		if kind == 'O' {
			observed, recorded = true, digest
		} else if observed {
			postObservation = true
		}
		return true
	}
	witness, err := operation(scope, func([32]byte) bool { return exchange('C', [32]byte{}) },
		func(digest [32]byte) bool { return exchange('O', digest) })
	if err != nil || !observed || !postObservation || recorded != witness || !alive || ctx.Err() != nil || witness == ([32]byte{}) ||
		!write(append([]byte{'F'}, witness[:]...)) {
		return refused
	}
	return nil
}
