// SPDX-License-Identifier: BSD-3-Clause

package smb

import (
	"errors"
	"net"
)

// LocalAccountRetirementState describes this server instance only.
type LocalAccountRetirementState uint8

const (
	// LocalAccountRetirementPending means logins are fenced and connection
	// owners were notified. Cleanup or earlier asynchronous replies may remain.
	LocalAccountRetirementPending LocalAccountRetirementState = iota + 1
	// LocalAccountRetirementRetryRequired means logins are fenced, but at
	// least one connection mailbox could not accept the transition. A repeat
	// call safely reschedules; it never reenables the account.
	LocalAccountRetirementRetryRequired
	// LocalAccountRetirementSettled is available on a repeat call only
	// after all original connection owners confirmed local cleanup.
	// It does not certify remote delivery, disk durability or future starts.
	LocalAccountRetirementSettled
)

var (
	ErrLocalRetirementUnavailable   = errors.New("smb: local account retirement unavailable")
	ErrLocalRetirementNotRegistered = errors.New("smb: local account not registered")
)

// RetireLocalAccount accepts an exact registered local NTLM account from a
// trusted administrator of this Server. It never authenticates the caller,
// persists a retirement across process restart, or deliberately closes a
// shared transport. NewDedicatedLocalServer disconnects only the original
// account's exclusively bound transports.
// The earliest result is pending, and is not a session settlement receipt.
func (s *Server) RetireLocalAccount(user string) (LocalAccountRetirementState, error) {
	return s.submitLocalRetirement(user, false)
}

// RetireFrozenDedicatedAccount requires a separate trusted administrator
// approval. A data-only ticket cannot be repurposed as a disconnect.
// Only a fully acknowledged freeze can precede this dedicated operation.
func (s *Server) RetireFrozenDedicatedAccount(user string) (LocalAccountRetirementState, error) {
	return s.submitRetirementMode(user, false, true)
}

func (s *Server) submitLocalRetirement(user string, dataOnly bool) (LocalAccountRetirementState, error) {
	return s.submitRetirementMode(user, dataOnly, false)
}

func (s *Server) submitRetirementMode(user string, dataOnly, afterPause bool) (LocalAccountRetirementState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, net.ErrClosed
	}
	if s.Kerberos != nil || s.DisableNTLM || user == "" {
		return 0, ErrLocalRetirementUnavailable
	}
	record, retired := s.retiredLocal[user]
	var prior *retirementRecord
	if afterPause {
		if dataOnly || !s.dedicatedLocal || !validDataAccount(user) || !retired || record == nil {
			return 0, ErrLocalRetirementUnavailable
		}
		if record.dataOnly {
			if record.remaining != 0 || record.priorFreeze != nil {
				return 0, ErrLocalRetirementUnavailable
			}
			prior = record
		} else if record.priorFreeze == nil {
			return 0, ErrLocalRetirementUnavailable
		}
	} else if retired && (record.dataOnly != dataOnly || record.priorFreeze != nil) {
		return 0, ErrLocalRetirementUnavailable
	}
	if !retired || prior != nil {
		if _, registered := s.users[user]; !retired && !registered {
			return 0, ErrLocalRetirementNotRegistered
		}
		if s.dedicatedLocal && !dataOnly {
			if !validDataAccount(user) {
				return 0, ErrLocalRetirementUnavailable
			}
			// Check the entire set before changing admission or posting a
			// ticket. Never infer ownership from one session in a mixed set.
			for c := range s.conns {
				if !c.validDedicatedBinding() || c.retirementTickets[user] != nil {
					return 0, ErrLocalRetirementUnavailable
				}
			}
		}
		if s.retiredLocal == nil {
			s.retiredLocal = make(map[string]*retirementRecord)
		}
		record = &retirementRecord{dataOnly: dataOnly, priorFreeze: prior}
		s.retiredLocal[user] = record
		delete(s.users, user)
		for c := range s.conns {
			expected := 0
			if s.dedicatedLocal && !dataOnly {
				if c.localPrincipal != user {
					continue
				}
				c.freezeAccountLocked(user)
			}
			if dataOnly {
				expected = c.freezeAccountLocked(user)
				if expected == 0 {
					continue
				}
			}
			record.remaining++
			if c.retirementTickets == nil {
				c.retirementTickets = make(map[string]*localTicket)
			}
			c.retirementTickets[user] = &localTicket{record: record, expected: expected}
		}
		// A first call always returns a submission, not a settlement.
		if record.remaining == 0 {
			return LocalAccountRetirementPending, nil
		}
	}
	for c := range s.conns {
		ticket := c.retirementTickets[user]
		if ticket == nil || ticket.record != record || ticket.queued {
			continue
		}
		ticket.queued = c.postLocalRetirement(localRetirement{user: user, ticket: ticket})
	}
	return s.localRetirementProgressLocked(user, record)
}

// LocalAccountRetirementStatus observes a previously requested retirement.
// It never fences a login, dispatches an owner ticket, or retries a mailbox.
// Unregistered and unretired accounts have the same unavailable response.
func (s *Server) LocalAccountRetirementStatus(user string) (LocalAccountRetirementState, error) {
	return s.localRetirementStatus(user, false)
}

func (s *Server) localRetirementStatus(user string, dataOnly bool) (LocalAccountRetirementState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.retiredLocal[user]
	if dataOnly && record != nil && record.priorFreeze != nil {
		record = record.priorFreeze
	}
	if s.closed || record == nil || record.dataOnly != dataOnly || s.Kerberos != nil || s.DisableNTLM {
		return 0, ErrLocalRetirementUnavailable
	}
	return s.localRetirementProgressLocked(user, record)
}

// Caller holds s.mu. A released owner can no longer acknowledge its
// outstanding ticket. Never infer cleanup from disconnection, or let a
// later connection stand in for the missing owner. Keep a live owner's
// retry actionable even when a different owner's receipt was lost.
func (s *Server) localRetirementProgressLocked(user string, record *retirementRecord) (LocalAccountRetirementState, error) {
	if record.remaining == 0 {
		return LocalAccountRetirementSettled, nil
	}
	outstanding := 0
	for c := range s.conns {
		ticket := c.retirementTickets[user]
		if ticket == nil || ticket.record != record {
			continue
		}
		if !ticket.queued {
			return LocalAccountRetirementRetryRequired, nil
		}
		outstanding++
	}
	if outstanding != record.remaining {
		return 0, ErrLocalRetirementUnavailable
	}
	return LocalAccountRetirementPending, nil
}
