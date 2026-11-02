package testfixture

import (
	"encoding/binary"
	"hash/crc32"
	"net"
	"sync"
)

// STUNPeer is an independent owned loopback protocol fixture, never imported by
// the product executable. It reflects the actual UDP source, not fake success.
type STUNPeer struct {
	conn     *net.UDPConn
	done     chan struct{}
	mu       sync.Mutex
	mode     string
	requests int
}

func NewSTUNPeer(network string) (*STUNPeer, error) {
	host := "127.0.0.1:0"
	if network == "udp6" {
		host = "[::1]:0"
	}
	a, e := net.ResolveUDPAddr(network, host)
	if e != nil {
		return nil, e
	}
	c, e := net.ListenUDP(network, a)
	if e != nil {
		return nil, e
	}
	p := &STUNPeer{conn: c, done: make(chan struct{}), mode: "respond"}
	go p.run()
	return p, nil
}
func (p *STUNPeer) Address() string     { return p.conn.LocalAddr().String() }
func (p *STUNPeer) SetMode(mode string) { p.mu.Lock(); p.mode = mode; p.mu.Unlock() }
func (p *STUNPeer) Requests() int       { p.mu.Lock(); defer p.mu.Unlock(); return p.requests }
func (p *STUNPeer) Close()              { p.conn.Close(); <-p.done }
func fixtureAttribute(b []byte, kind uint16, value []byte) []byte {
	offset := len(b)
	b = append(b, byte(kind>>8), byte(kind), byte(len(value)>>8), byte(len(value)))
	b = append(b, value...)
	for (len(b)-offset)%4 != 0 {
		b = append(b, 0)
	}
	return b
}
func fixtureFingerprint(b []byte) []byte {
	b = fixtureAttribute(b, 0x8028, make([]byte, 4))
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)-20))
	binary.BigEndian.PutUint32(b[len(b)-4:], crc32.ChecksumIEEE(b[:len(b)-8])^0x5354554e)
	return b
}
func (p *STUNPeer) run() {
	defer close(p.done)
	buffer := make([]byte, 2049)
	for {
		n, from, e := p.conn.ReadFromUDP(buffer)
		if e != nil {
			return
		}
		if n != 28 || binary.BigEndian.Uint16(buffer[:2]) != 1 || binary.BigEndian.Uint16(buffer[2:4]) != 8 || binary.BigEndian.Uint32(buffer[4:8]) != 0x2112a442 || binary.BigEndian.Uint32(buffer[24:28]) != crc32.ChecksumIEEE(buffer[:20])^0x5354554e {
			continue
		}
		p.mu.Lock()
		p.requests++
		mode, count := p.mode, p.requests
		p.mu.Unlock()
		if mode == "drop" || mode == "drop-first" && count == 1 {
			continue
		}
		b := make([]byte, 20)
		binary.BigEndian.PutUint16(b[:2], 0x0101)
		copy(b[4:20], buffer[4:20])
		if mode == "wrong-transaction" || mode == "flood" {
			b[8] ^= 1
		}
		switch mode {
		case "malformed":
			b = []byte{1}
		case "oversize":
			b = make([]byte, 2049)
		case "auth", "redirect", "server-error":
			binary.BigEndian.PutUint16(b[:2], 0x0111)
			value := []byte{0, 0, 4, 1}
			if mode == "redirect" {
				value[2] = 3
				value[3] = 0
			}
			if mode == "server-error" {
				value[2] = 5
				value[3] = 0
			}
			b = fixtureAttribute(b, 0x0009, value)
			b = fixtureFingerprint(b)
		default:
			observed := from.AddrPort()
			addr := observed.Addr().Unmap()
			raw := addr.AsSlice()
			value := make([]byte, 4+len(raw))
			value[1] = 1
			if addr.Is6() {
				value[1] = 2
			}
			binary.BigEndian.PutUint16(value[2:4], observed.Port()^0x2112)
			mask := append([]byte{0x21, 0x12, 0xa4, 0x42}, b[8:20]...)
			for i := range raw {
				value[4+i] = raw[i] ^ mask[i]
			}
			b = fixtureAttribute(b, 0x0020, value)
			if mode == "integrity" {
				b = fixtureAttribute(b, 0x0008, make([]byte, 20))
			}
			if mode != "bare" {
				b = fixtureFingerprint(b)
			} else {
				binary.BigEndian.PutUint16(b[2:4], uint16(len(b)-20))
			}
			if mode == "bad-fingerprint" {
				b[len(b)-1] ^= 1
			}
		}
		copies := 1
		if mode == "flood" {
			copies = 20
		}
		for i := 0; i < copies; i++ {
			p.conn.WriteToUDP(b, from)
		}
	}
}
