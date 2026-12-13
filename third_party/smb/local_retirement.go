// SPDX-License-Identifier: BSD-3-Clause

package smb

// localRetirement names one already-admitted local account. This mailbox is
// internal: it does not authenticate an administrator or remove an account
// from the login database, and enqueueing never means cleanup has finished.
type localRetirement struct {
	user   string
	ticket *localTicket
}

// Record and ticket fields are guarded by Server.mu. A record never holds
// a connection open. A missing acknowledgement cannot be replaced by a
// later owner, or inferred from a disconnected transport.
type retirementRecord struct {
	remaining int
	dataOnly  bool
	// An upgrade preserves only the original, already settled data record.
	// No connection, session or secret is retained by either record.
	priorFreeze *retirementRecord
}
type localTicket struct {
	record   *retirementRecord
	expected int
	queued   bool
}

func (c *conn) completeRetirementTicket(r localRetirement, outcome sessionDrain) {
	if r.ticket == nil {
		return
	}
	c.srv.mu.Lock()
	defer c.srv.mu.Unlock()
	if c.retirementTickets[r.user] == r.ticket {
		delete(c.retirementTickets, r.user)
		// Consume the ticket even on failure: retrying after teardown
		// would find no sessions and mint a false acknowledgement.
		// The outstanding deficit uses the existing lost-owner result.
		if outcome == drainJoined {
			r.ticket.record.remaining--
		}
	}
}

const maxLocalRetirementPending = 8

func (c *conn) enqueueLocalRetirement(user string) bool {
	return c.postLocalRetirement(localRetirement{user: user})
}

func (c *conn) postLocalRetirement(r localRetirement) bool {
	if c == nil || c.srv == nil || c.srv.Kerberos != nil || c.srv.DisableNTLM || r.user == "" {
		return false
	}
	select {
	case c.localRetirements <- r:
		return true
	default:
		return false
	}
}

// drainLocalRetirements is called only by the connection reader, before it
// submits another frame, after joining the already submitted ordinary frames.
// The idle owner also consumes this mailbox independently of incoming frames.
func (c *conn) drainLocalRetirements(waitFrames func()) {
	var next localRetirement
	select {
	case next = <-c.localRetirements:
	default:
		return
	}
	c.applyLocalRetirements(next, waitFrames)
}

func (c *conn) applyLocalRetirements(next localRetirement, waitFrames func()) {
	waitFrames()
	for i := 0; ; i++ {
		c.mu.Lock()
		var ids []uint64
		for id, sess := range c.sessions {
			if sess.user == next.user {
				ids = append(ids, id)
			}
		}
		c.mu.Unlock()
		dedicated := c.srv.dedicatedLocal && next.ticket != nil && !next.ticket.record.dataOnly
		if dedicated && !c.matchesDedicatedOwner(next) {
			c.completeRetirementTicket(next, drainUnconfirmed)
			return
		}
		outcome := drainJoined
		if next.ticket != nil && next.ticket.record.dataOnly {
			outcome = c.drainAccountData(ids, next.ticket.expected)
		} else {
			for _, id := range ids {
				sess := c.sessions[id]
				if c.endSession(id) != drainJoined {
					outcome = drainUnconfirmed
				}
				// No protocol response is owed for an administrative retirement.
				// endSession joined this session's final protected writes.
				sess.wipe()
			}
		}
		if dedicated {
			// The reader owns the session teardown. Close this one socket
			// outside both locks; serve must still join its frame reader.
			c.dedicatedExit = next
			if err := c.nc.Close(); err != nil || outcome != drainJoined || c.frameFailed {
				c.dedicatedFailed = true
			}
			return
		}
		c.completeRetirementTicket(next, outcome)
		if i+1 == maxLocalRetirementPending {
			return
		}
		select {
		case next = <-c.localRetirements:
		default:
			return
		}
	}
}
