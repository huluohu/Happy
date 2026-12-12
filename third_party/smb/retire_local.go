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
// disconnects a transport, or persists a retirement across process restart.
// The earliest result is pending, and is not a session settlement receipt.
func (s *Server) RetireLocalAccount(user string) (LocalAccountRetirementState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, net.ErrClosed
	}
	if s.Kerberos != nil || s.DisableNTLM || user == "" {
		return 0, ErrLocalRetirementUnavailable
	}
	record, retired := s.retiredLocal[user]
	if !retired {
		if _, registered := s.users[user]; !registered {
			return 0, ErrLocalRetirementNotRegistered
		}
		if s.retiredLocal == nil {
			s.retiredLocal = make(map[string]*retirementRecord)
		}
		record = &retirementRecord{remaining: len(s.conns)}
		s.retiredLocal[user] = record
		delete(s.users, user)
		for c := range s.conns {
			if c.retirementTickets == nil {
				c.retirementTickets = make(map[string]*localTicket)
			}
			c.retirementTickets[user] = &localTicket{record: record}
		}
	} else if record.remaining == 0 {
		return LocalAccountRetirementSettled, nil
	}
	outcome := LocalAccountRetirementPending
	for c := range s.conns {
		ticket := c.retirementTickets[user]
		if ticket == nil || ticket.queued {
			continue
		}
		ticket.queued = c.postLocalRetirement(localRetirement{user: user, ticket: ticket})
		if !ticket.queued {
			outcome = LocalAccountRetirementRetryRequired
		}
	}
	return outcome, nil
}

// LocalAccountRetirementStatus observes a previously requested retirement.
// It never fences a login, dispatches an owner ticket, or retries a mailbox.
// Unregistered and unretired accounts have the same unavailable response.
func (s *Server) LocalAccountRetirementStatus(user string) (LocalAccountRetirementState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.retiredLocal[user]
	if s.closed || record == nil || s.Kerberos != nil || s.DisableNTLM {
		return 0, ErrLocalRetirementUnavailable
	}
	if record.remaining == 0 {
		return LocalAccountRetirementSettled, nil
	}
	for c := range s.conns {
		if ticket := c.retirementTickets[user]; ticket != nil && ticket.record == record && !ticket.queued {
			return LocalAccountRetirementRetryRequired, nil
		}
	}
	return LocalAccountRetirementPending, nil
}
