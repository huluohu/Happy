// SPDX-License-Identifier: BSD-3-Clause

package smb

import (
	"encoding/binary"
	"regexp"
)

// LocalDataFreezeState is distinct from hard retirement: the original
// transport sessions remain alive for protected refusals and ordinary logoff.
type LocalDataFreezeState uint8

const (
	// Original data operations or their final responses may still be draining.
	LocalDataFreezePending LocalDataFreezeState = iota + 1
	// Admission is closed. Only explicit resubmission can retry a full mailbox.
	LocalDataFreezeRetryRequired
	// Original owners confirmed local cleanup. Not delivery, durability,
	// rollback, logout or a ban surviving a server restart.
	LocalDataFreezeSettled
)

var localDataAccount = regexp.MustCompile("^[a-z_][a-z0-9_-]{0,31}$")

func validDataAccount(user string) bool {
	return localDataAccount.MatchString(user) && user != "root" && user != "guest" && user != "nobody"
}

// FreezeLocalAccountData is for a trusted owner after separate review.
// It does not authenticate or normalize its caller's selection. It blocks
// new local logins and data commands, not transport cleanup, until restart.
// Previously admitted work and normal close effects can still complete.
func (s *Server) FreezeLocalAccountData(user string) (LocalDataFreezeState, error) {
	if !validDataAccount(user) {
		return 0, ErrLocalRetirementUnavailable
	}
	return localDataResult(s.submitLocalRetirement(user, true))
}

// LocalAccountDataFreezeStatus never submits, retries or substitutes a hard
// retirement receipt for an access freeze.
func (s *Server) LocalAccountDataFreezeStatus(user string) (LocalDataFreezeState, error) {
	if !validDataAccount(user) {
		return 0, ErrLocalRetirementUnavailable
	}
	return localDataResult(s.localRetirementStatus(user, true))
}

func localDataResult(state LocalAccountRetirementState, err error) (LocalDataFreezeState, error) {
	if err != nil {
		return 0, err
	}
	switch state {
	case LocalAccountRetirementPending:
		return LocalDataFreezePending, nil
	case LocalAccountRetirementRetryRequired:
		return LocalDataFreezeRetryRequired, nil
	case LocalAccountRetirementSettled:
		return LocalDataFreezeSettled, nil
	default:
		return 0, ErrLocalRetirementUnavailable
	}
}

// Server.mu is held across registration and the complete admission cutoff.
// Retain counts only: tickets never own a session, handle, or key.
func (c *conn) freezeAccountLocked(user string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	// A LOGOFF owns this cleanup, not the new data request. Wait for
	// its barrier, then treat a missing original owner as unconfirmed.
	if c.endingUser == user {
		n++
	}
	for _, se := range c.sessions {
		if se.user == user {
			se.dataFrozen = true
			n++
		}
	}
	return n
}

// The connection owner already joined all ordinary frames. Claim every
// selected wait before closing any files; otherwise closing one file might
// deliver a change to another frozen session. Never touch another account.
func (c *conn) drainAccountData(ids []uint64, expected int) sessionDrain {
	result := drainJoined
	if len(ids) != expected || c.frameFailed {
		result = drainUnconfirmed
	}
	waits := make(map[uint64][]*pendingOp, len(ids))
	c.mu.Lock()
	for _, sid := range ids {
		if !c.sessions[sid].dataFrozen {
			result = drainUnconfirmed
			continue
		}
		waits[sid] = c.claimSessionWaitsLocked(sid)
	}
	c.mu.Unlock()
	for _, ops := range waits {
		for _, op := range ops {
			op.stop()
		}
	}
	for sid, ops := range waits {
		se := c.sessions[sid]
		if stopAndJoinSessionWork(se, ops) != drainJoined || se.incompleteClose {
			result = drainUnconfirmed
		}
	}
	for sid, ops := range waits {
		se := c.sessions[sid]
		for _, op := range ops {
			// The original live session protects exactly one terminal
			// cancellation. Never send plaintext in place of encryption.
			if op.encrypted && se.crypto == nil || !op.encrypted && len(se.signingKey) == 0 {
				result = drainUnconfirmed
				continue
			}
			h := header{command: op.command, messageID: op.messageID, sessionID: sid}
			reply := asyncResponse(h, statusCancelled, op.asyncID, 9)
			binary.LittleEndian.PutUint16(reply[headerLen:], 9)
			binary.LittleEndian.PutUint16(reply[offCredits:], 0)
			c.noteReply(reply)
			if c.sendAsyncFinal(op, se, sid, reply) != nil {
				result = drainUnconfirmed
			}
		}
		c.endExchange(sid)
	}
	for _, of := range c.files {
		if _, ok := waits[of.session]; ok {
			if !c.closeOpen(of) {
				result = drainUnconfirmed
			}
		}
	}
	return result
}
