package core

import (
	"errors"
	"net"
	"os"
	"sync"
	"time"
)

// tcpIdleActivity owns one deadline shared by both directions. Only completed
// positive I/O renews it. It adds no timer or goroutine to an admitted session.
type tcpIdleActivity struct {
	mu          sync.Mutex
	connections [2]net.Conn
	idle        time.Duration
	deadline    time.Time
}

func newTCPIdleActivity(a, b net.Conn, idle time.Duration) (*tcpIdleActivity, error) {
	s := &tcpIdleActivity{connections: [2]net.Conn{a, b}, idle: idle}
	return s, s.touch()
}

func (s *tcpIdleActivity) touch() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	deadline := time.Now().Add(s.idle)
	for _, c := range s.connections {
		if err := c.SetDeadline(deadline); err != nil {
			// Never leave one direction running without a bounded deadline if
			// initialization or renewal fails. Close wakes pending I/O as well.
			s.deadline = time.Time{}
			for _, peer := range s.connections {
				peer.Close()
			}
			return err
		}
	}
	s.deadline = deadline
	return nil
}

func (s *tcpIdleActivity) renewedAfterTimeout(err error) bool {
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Now().Before(s.deadline)
}

// Deliberately implements only Reader/Writer: embedding net.Conn or exposing
// ReaderFrom/WriterTo could let io.Copy bypass activity accounting.
type tcpIdleIO struct {
	conn     net.Conn
	activity *tcpIdleActivity
}

func (c tcpIdleIO) Read(p []byte) (int, error) {
	for {
		n, err := c.conn.Read(p)
		if n > 0 {
			if update := c.activity.touch(); update != nil {
				return n, update
			}
			// Positive progress renewed the expired deadline. Deliver these
			// bytes now; the next call will observe any later real error.
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return n, nil
			}
		}
		if n == 0 && c.activity.renewedAfterTimeout(err) {
			continue
		}
		return n, err
	}
}

func (c tcpIdleIO) Write(p []byte) (int, error) {
	written := 0
	for {
		n, err := c.conn.Write(p[written:])
		written += n
		if n > 0 {
			if update := c.activity.touch(); update != nil {
				return written, update
			}
		}
		// Only retry a renewed deadline, and only the not-yet-accepted suffix.
		// A transport timeout is not a local deadline and must propagate.
		if c.activity.renewedAfterTimeout(err) {
			if written == len(p) {
				return written, nil
			}
			continue
		}
		return written, err
	}
}
