// SPDX-License-Identifier: BSD-3-Clause

package smb

import (
	"io"
	"net"
	"time"
)

type socketFrame struct {
	msg []byte
	err error
}

// frameReader owns only socket reads. At most one byte is read before the
// connection owner acquires the normal in-flight slot and grants the rest.
type frameReader struct {
	first chan error
	grant chan struct{}
	frame chan socketFrame
	stop  chan struct{}
	done  chan struct{}
}

func startFrameReader(conn net.Conn, record time.Duration) *frameReader {
	r := &frameReader{
		first: make(chan error), grant: make(chan struct{}), frame: make(chan socketFrame),
		stop: make(chan struct{}), done: make(chan struct{}),
	}
	go r.run(conn, record)
	return r
}

func (r *frameReader) run(conn net.Conn, record time.Duration) {
	defer close(r.done)
	pr := &prefixed{}
	for {
		var first [1]byte
		_, err := io.ReadFull(conn, first[:])
		select {
		case r.first <- err:
		case <-r.stop:
			return
		}
		if err != nil {
			return
		}
		select {
		case <-r.grant:
		case <-r.stop:
			return
		}
		if record > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(record))
		}
		pr.reset(conn, first[0])
		msg, err := readFrame(pr)
		if record > 0 {
			_ = conn.SetReadDeadline(time.Time{})
		}
		select {
		case r.frame <- socketFrame{msg, err}:
		case <-r.stop:
			return
		}
		if err != nil {
			return
		}
	}
}

func (r *frameReader) close(conn net.Conn) {
	close(r.stop)
	_ = conn.Close() // unblock a reader that is waiting for the next byte
	<-r.done
}
