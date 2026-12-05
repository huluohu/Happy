package dlnaservice

import (
	"bytes"
	"errors"
	"fmt"
	"golang.org/x/net/ipv4"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

func (s *Service) ssdpTypes() []string {
	return []string{"upnp:rootdevice", "uuid:" + strings.ToLower(s.cfg.DeviceID), mediaServer, contentDirectory, connectionManager}
}
func (s *Service) usn(st string) string {
	uuid := "uuid:" + strings.ToLower(s.cfg.DeviceID)
	if st == uuid {
		return uuid
	}
	return uuid + "::" + st
}
func (s *Service) notify(subtype string) {
	if s.udp == nil || (subtype == "ssdp:alive" && s.ctx.Err() != nil) {
		return
	}
	for _, target := range s.cfg.SSDP.NotifyTargets {
		for _, st := range s.ssdpTypes() {
			var b strings.Builder
			fmt.Fprintf(&b, "NOTIFY * HTTP/1.1\r\nHOST: %s\r\nNT: %s\r\nNTS: %s\r\nUSN: %s\r\n", target, st, subtype, s.usn(st))
			if subtype == "ssdp:alive" {
				fmt.Fprintf(&b, "CACHE-CONTROL: max-age=%d\r\nLOCATION: %s/description.xml\r\nSERVER: Happy/1.0 UPnP/1.0 HappyMedia/1.0\r\n", int(s.cfg.SSDP.MaxAge.Seconds()), s.address)
			}
			b.WriteString("\r\n")
			_ = s.writeSSDP([]byte(b.String()), target)
		}
	}
}
func (s *Service) startSSDP() error {
	if s.cfg.SSDP == nil {
		return nil
	}
	if e := s.prepareSSDP(); e != nil {
		return e
	}
	s.notify("ssdp:alive")
	s.workers.Add(2)
	go s.readSSDP(s.udp, s.packetUDP, false)
	if s.groupUDP != nil {
		s.workers.Add(1)
		go s.readSSDP(s.groupUDP, s.packetGroup, true)
	}
	go func() {
		defer s.workers.Done()
		ticker := time.NewTicker(s.cfg.SSDP.MaxAge / 2)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				s.notify("ssdp:alive")
			}
		}
	}()
	return nil
}
func parseSearch(packet []byte, listen string) (st string, mx time.Duration, err error) {
	if len(packet) > 2048 || !bytes.HasSuffix(packet, []byte("\r\n\r\n")) || bytes.Contains(packet, []byte{0}) {
		return "", 0, errors.New("size")
	}
	lines := strings.Split(string(packet), "\r\n")
	if len(lines) < 7 || lines[0] != "M-SEARCH * HTTP/1.1" {
		return "", 0, errors.New("method")
	}
	headers := map[string]string{}
	for i, line := range lines[1:] {
		if line == "" {
			if i != len(lines)-3 {
				return "", 0, errors.New("body")
			}
			break
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			return "", 0, errors.New("folding")
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok || key == "" || strings.TrimSpace(key) != key {
			return "", 0, errors.New("header")
		}
		key = strings.ToLower(key)
		if _, ok = headers[key]; ok {
			return "", 0, errors.New("duplicate")
		}
		headers[key] = strings.TrimSpace(value)
	}
	if headers["host"] != "239.255.255.250:1900" && headers["host"] != listen {
		return "", 0, errors.New("host")
	}
	if headers["man"] != `"ssdp:discover"` {
		return "", 0, errors.New("man")
	}
	n, e := strconv.Atoi(headers["mx"])
	if e != nil || n < 1 || n > 5 {
		return "", 0, errors.New("mx")
	}
	if headers["st"] == "" || headers["content-length"] != "" || headers["transfer-encoding"] != "" {
		return "", 0, errors.New("st/body")
	}
	return headers["st"], time.Duration(n) * time.Second, nil
}
func (s *Service) readSSDP(conn *net.UDPConn, packet *ipv4.PacketConn, group bool) {
	defer s.workers.Done()
	buf := make([]byte, 2049)
	for {
		n, from, e := s.receiveSSDP(conn, packet, group, buf)
		if e != nil {
			s.cancel()
			return
		}
		if n == 0 || !from.IsValid() || !s.networkOK() {
			continue
		}
		if !s.allowed(from.Addr().Unmap()) {
			continue
		}
		if !s.admitSSDP() {
			continue
		}
		st, mx, e := parseSearch(buf[:n], s.ssdpAddress)
		if e != nil {
			continue
		}
		types := []string{}
		for _, t := range s.ssdpTypes() {
			if st == "ssdp:all" || st == t {
				types = append(types, t)
			}
		}
		if len(types) == 0 {
			continue
		}
		select {
		case s.ssdpPending <- struct{}{}:
		default:
			continue
		}
		s.workers.Add(1)
		go func(target netip.AddrPort, types []string, mx time.Duration) {
			defer s.workers.Done()
			defer func() { <-s.ssdpPending }()
			timer := time.NewTimer(time.Duration(rand.Int64N(int64(mx))))
			defer timer.Stop()
			select {
			case <-s.ctx.Done():
				return
			case <-timer.C:
			}
			for _, t := range types {
				if s.ctx.Err() != nil {
					return
				}
				packet := fmt.Sprintf("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=%d\r\nDATE: %s\r\nEXT:\r\nLOCATION: %s/description.xml\r\nSERVER: Happy/1.0 UPnP/1.0 HappyMedia/1.0\r\nST: %s\r\nUSN: %s\r\n\r\n", int(s.cfg.SSDP.MaxAge.Seconds()), time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"), s.address, t, s.usn(t))
				_ = s.writeSSDP([]byte(packet), target)
			}
		}(from, types, mx)
	}
}
