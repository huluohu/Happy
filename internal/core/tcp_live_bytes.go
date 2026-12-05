package core

import "net"

// tcpObservedConn sits inside tcpIdleIO, not directly at io.Copy. Each positive
// underlying write is attributed to its captured generation before idle renewal
// can fail. Retries therefore count only newly accepted suffix bytes. The outer
// tcpIdleIO still hides optional copy fast paths and owns all deadline behavior.
// Local write acceptance does not imply remote application delivery.
type tcpObservedConn struct {
	net.Conn
	observation *forwardingObservation
	toTarget    bool
}

func (c tcpObservedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.observation.tcpWritten(n, c.toTarget)
	return n, err
}
