// SPDX-License-Identifier: BSD-3-Clause

package smb

import (
	"testing"
	"testing/synctest"
)

func TestClaimSessionWaitsAcrossOpens(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a1, a2, b := &session{user: "a"}, &session{user: "a"}, &session{user: "b"}
		c := &conn{
			sessions: map[uint64]*session{1: a1, 2: a2, 3: b},
			waiting:  make(map[uint64]*pendingOp),
		}
		add := func(sid uint64, cmd command, file byte) *pendingOp {
			op, _ := c.beginAsync(header{sessionID: sid, command: cmd, messageID: uint64(file)}, [16]byte{file})
			return op
		}
		lock := add(1, cmdLock, 1)
		notify := add(1, cmdChangeNotify, 2)
		sameAccount := add(2, cmdLock, 3)
		other := add(3, cmdChangeNotify, 4)

		// Both waits on A1 must be signaled before joining either worker.
		c.runAsync(lock, func() { <-lock.cancel })
		c.runAsync(notify, func() { <-notify.cancel })
		// A final reply can still be in progress after it left waiting.
		finish := make(chan struct{})
		a1.workers.Go(func() { <-finish })
		releaseOthers := make(chan struct{})
		defer close(releaseOthers)
		c.runAsync(sameAccount, func() { <-releaseOthers })
		c.runAsync(other, func() { <-releaseOthers })

		c.mu.Lock()
		claimed := c.claimSessionWaitsLocked(1)
		again := c.claimSessionWaitsLocked(1)
		c.mu.Unlock()
		done := make(chan struct{})
		go func() {
			stopAndJoinSessionWork(a1, claimed)
			close(done)
		}()
		synctest.Wait()
		closed := func(ch <-chan struct{}) bool {
			select {
			case <-ch:
				return true
			default:
				return false
			}
		}
		if len(claimed) != 2 || len(again) != 0 || !closed(lock.cancel) || !closed(notify.cancel) {
			t.Error("both opens must be claimed exactly once and stopped before joining")
		}
		if closed(done) {
			t.Error("joined while a detached result was still in flight")
		}
		close(finish)
		synctest.Wait()
		if !closed(done) {
			t.Error("selected drain did not finish independently of A2 and B")
		}
		if len(c.waiting) != 2 || c.waiting[sameAccount.asyncID] != sameAccount ||
			c.waiting[other.asyncID] != other || closed(sameAccount.cancel) || closed(other.cancel) {
			t.Error("another session's wait was changed")
		}
		if len(c.sessions) != 3 || c.sessions[1] != a1 || c.sessions[2] != a2 || c.sessions[3] != b {
			t.Error("claim changed session lifetime")
		}
		lock.stop()
		notify.stop()
	})
}
