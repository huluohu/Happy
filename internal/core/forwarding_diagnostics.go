package core

import (
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

const forwardingCounterMax uint64 = 1<<53 - 1

// ForwardingDiagnostic is a fixed-size passive observation of one runtime
// generation. Socket writes and dials never imply remote application health.
type ForwardingDiagnostic struct {
	Version   int                      `json:"version"`
	Protocol  string                   `json:"protocol"`
	Instance  string                   `json:"instance"`
	StartedAt time.Time                `json:"startedAt"`
	SampledAt time.Time                `json:"sampledAt"`
	Code      string                   `json:"code"`
	At        time.Time                `json:"at,omitzero"`
	TCP       *TCPForwardingDiagnostic `json:"tcp,omitempty"`
	UDP       *UDPForwardingDiagnostic `json:"udp,omitempty"`
}
type TCPForwardingDiagnostic struct {
	Accepted         uint64 `json:"accepted"`
	Connected        uint64 `json:"connected"`
	Active           uint64 `json:"active"`
	BytesToTarget    uint64 `json:"bytesToTarget"`
	BytesToClient    uint64 `json:"bytesToClient"`
	DialFailures     uint64 `json:"dialFailures"`
	TransferFailures uint64 `json:"transferFailures"`
	SourceRejected   uint64 `json:"sourceRejected"`
	LocalRejected    uint64 `json:"localRejected"`
	GlobalRejected   uint64 `json:"globalRejected"`
}
type UDPForwardingDiagnostic struct {
	Received        uint64 `json:"received"`
	Forwarded       uint64 `json:"forwarded"`
	Replied         uint64 `json:"replied"`
	Active          uint64 `json:"active"`
	BytesToTarget   uint64 `json:"bytesToTarget"`
	BytesToClient   uint64 `json:"bytesToClient"`
	SourceRejected  uint64 `json:"sourceRejected"`
	Oversized       uint64 `json:"oversized"`
	SessionRejected uint64 `json:"sessionRejected"`
	GlobalRejected  uint64 `json:"globalRejected"`
	DialFailures    uint64 `json:"dialFailures"`
	WriteFailures   uint64 `json:"writeFailures"`
	ReadFailures    uint64 `json:"readFailures"`
	ReplyFailures   uint64 `json:"replyFailures"`
	ReplyOversized  uint64 `json:"replyOversized"`
}
type forwardingObservation struct {
	mu      sync.Mutex
	value   ForwardingDiagnostic
	stopped bool
}

func newForwardingObservation(protocol string) *forwardingObservation {
	d := &forwardingObservation{value: ForwardingDiagnostic{Version: 1, Protocol: protocol, Instance: NewID(), StartedAt: time.Now().UTC(), Code: "no_traffic"}}
	if protocol == "tcp" {
		d.value.TCP = &TCPForwardingDiagnostic{}
	} else {
		d.value.UDP = &UDPForwardingDiagnostic{}
	}
	return d
}
func forwardingAdd(n *uint64, delta uint64) {
	if *n >= forwardingCounterMax || delta >= forwardingCounterMax-*n {
		*n = forwardingCounterMax
	} else {
		*n += delta
	}
}
func (d *forwardingObservation) update(code string, change func(*ForwardingDiagnostic)) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped {
		return
	}
	if change != nil {
		change(&d.value)
	}
	if code != "" {
		d.value.Code = code
		d.value.At = time.Now().UTC()
	}
}
func (d *forwardingObservation) release() {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.value.TCP != nil && d.value.TCP.Active > 0 {
		d.value.TCP.Active--
	}
	if d.value.UDP != nil && d.value.UDP.Active > 0 {
		d.value.UDP.Active--
	}
}
func (d *forwardingObservation) stop() { d.stopWithCode("") }

func (d *forwardingObservation) stopWithCode(code string) {
	if d != nil {
		d.mu.Lock()
		if !d.stopped && code != "" {
			d.value.Code = code
			d.value.At = time.Now().UTC()
		}
		d.stopped = true
		d.mu.Unlock()
	}
}
func (d *forwardingObservation) snapshot() ForwardingDiagnostic {
	d.mu.Lock()
	defer d.mu.Unlock()
	value := d.value
	value.SampledAt = time.Now().UTC()
	if value.TCP != nil {
		c := *value.TCP
		value.TCP = &c
	}
	if value.UDP != nil {
		c := *value.UDP
		value.UDP = &c
	}
	return value
}
func (f *forward) forwardingObservation() *forwardingObservation {
	if f.udp != nil {
		return f.udp.diagnostic
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.forwardStats
}
func (f *forward) forwardingReject(code string) {
	d := f.forwardingObservation()
	d.update(code, func(v *ForwardingDiagnostic) {
		switch code {
		case "source_rejected":
			forwardingAdd(&v.TCP.SourceRejected, 1)
		case "local_budget_rejected":
			forwardingAdd(&v.TCP.LocalRejected, 1)
		case "global_budget_rejected":
			forwardingAdd(&v.TCP.GlobalRejected, 1)
		}
	})
}

// Count only positive local socket writes, never reads or copy completion.
func (d *forwardingObservation) tcpWritten(n int, toTarget bool) {
	if n <= 0 {
		return
	}
	d.update("traffic_observed", func(v *ForwardingDiagnostic) {
		if toTarget {
			forwardingAdd(&v.TCP.BytesToTarget, uint64(n))
		} else {
			forwardingAdd(&v.TCP.BytesToClient, uint64(n))
		}
	})
}
func (d *forwardingObservation) tcpCopyFinished(err error) {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return
	}
	d.update("transfer_failed", func(v *ForwardingDiagnostic) { forwardingAdd(&v.TCP.TransferFailures, 1) })
}
