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
// a connection open. An owner disappearing without an acknowledgement
// leaves the request pending rather than minting a false receipt.
type retirementRecord struct{ remaining int }
type localTicket struct {
	record *retirementRecord
	queued bool
}

func (c *conn) acknowledgeRetirement(r localRetirement) {
	if r.ticket == nil {
		return
	}
	c.srv.mu.Lock()
	defer c.srv.mu.Unlock()
	if c.retirementTickets[r.user] == r.ticket {
		delete(c.retirementTickets, r.user)
		r.ticket.record.remaining--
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
		for _, id := range ids {
			sess := c.sessions[id]
			c.endSession(id)
			// No protocol response is owed for an administrative retirement.
			// endSession joined this session's final protected writes.
			sess.wipe()
		}
		c.acknowledgeRetirement(next)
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
