package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/cloudsoda/go-smb2"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

const addr = "192.168.57.10:14445"
const allowed = "192.168.57.21"
const denied = "192.168.57.22"

type tap struct {
	net.Conn
	mu          sync.Mutex
	buf         [2][]byte
	encrypted   [2]int
	required    bool
	denySession bool
	dialect     uint16
}

func (t *tap) feed(direction int, p []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf[direction] = append(t.buf[direction], p...)
	b := t.buf[direction]
	for len(b) >= 4 {
		n := int(binary.BigEndian.Uint32(b[:4]))
		if n < 48 || n > 2<<20 || len(b) < n+4 {
			break
		}
		q := b[4 : n+4]
		if bytes.HasPrefix(q, []byte("\xfdSMB")) {
			t.encrypted[direction]++
		}
		if direction == 1 && bytes.HasPrefix(q, []byte("\xfeSMB")) && len(q) >= 64 && binary.LittleEndian.Uint16(q[12:14]) == 1 && binary.LittleEndian.Uint32(q[8:12]) == 0xc0000022 {
			t.denySession = true
		}
		if direction == 1 && bytes.HasPrefix(q, []byte("\xfeSMB")) && len(q) >= 70 && binary.LittleEndian.Uint16(q[12:14]) == 0 {
			t.required = binary.LittleEndian.Uint16(q[66:68])&2 != 0
			t.dialect = binary.LittleEndian.Uint16(q[68:70])
		}
		b = b[n+4:]
	}
	t.buf[direction] = b
}
func (t *tap) Read(p []byte) (int, error)  { n, e := t.Conn.Read(p); t.feed(1, p[:n]); return n, e }
func (t *tap) Write(p []byte) (int, error) { n, e := t.Conn.Write(p); t.feed(0, p[:n]); return n, e }
func dial(ctx context.Context, ip string) (net.Conn, error) {
	return (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}, Timeout: 4 * time.Second}).DialContext(ctx, "tcp4", addr)
}
func login(ctx context.Context, user, pass string, vers uint16) (*smb2.Session, *tap, error) {
	c, e := dial(ctx, allowed)
	if e != nil {
		return nil, nil, e
	}
	t := &tap{Conn: c}
	d := smb2.Dialer{Negotiator: smb2.Negotiator{SpecifiedDialect: vers, RequireMessageSigning: true}, Initiator: &smb2.NTLMInitiator{User: user, Password: pass}}
	s, e := d.DialConn(ctx, t, addr)
	if e != nil {
		t.Close()
		return nil, t, e
	}
	return s.WithContext(ctx), t, nil
}
func loginFile(ctx context.Context, path string, vers uint16) (*smb2.Session, *tap, error) {
	p, e := os.ReadFile(path)
	if e != nil {
		return nil, nil, e
	}
	var c struct{ Username, Password string }
	e = json.Unmarshal(p, &c)
	clear(p)
	if e != nil {
		return nil, nil, e
	}
	return login(ctx, c.Username, c.Password, vers)
}
func must(e error) {
	if e != nil {
		panic(e)
	}
}
func refusal(e error) {
	// This independent client converts server STATUS_ACCESS_DENIED on TREE_CONNECT
	// to os.ErrPermission; other operations may expose the exact response code.
	if errors.Is(e, os.ErrPermission) {
		return
	}
	var r *smb2.ResponseError
	if !errors.As(e, &r) || (r.Code != 0xc0000022 && r.Code != 0xc00000a2) {
		panic(fmt.Sprintf("server permission refusal missing: %v", e))
	}
}
func main() {
	if len(os.Args) != 2 {
		panic("exact fixture mode required")
	}
	m := os.Args[1]
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	if strings.HasPrefix(m, "ordinary-") {
		checkOrdinary(ctx, m)
		return
	}
	if m == "hold" {
		s, wire, e := loginFile(ctx, "/mnt/fixture/main.json", 0x0311)
		must(e)
		defer wire.Close()
		sh, e := s.Mount("happy")
		must(e)
		defer sh.Umount()
		_, e = sh.WithContext(ctx).ReadFile("witness.bin")
		must(e)
		fmt.Println("HOLD-ESTABLISHED")
		for i := 0; i < 90; i++ {
			time.Sleep(250 * time.Millisecond)
			if _, e = sh.WithContext(ctx).ReadFile("witness.bin"); e != nil {
				fmt.Println("HOLD-CLOSED-ON-REVOKE")
				return
			}
		}
		panic("held session retained access")
	}
	if m != "check" {
		panic("unknown mode")
	}
	c, e := dial(ctx, denied)
	must(e) // the TCP peer reached this exact server; now require close before SMB
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := c.Read(make([]byte, 16))
	if n != 0 || err == nil || strings.Contains(err.Error(), "timeout") {
		panic("unexpected client was not closed before negotiation")
	}
	c.Close()

	if s, t, e := loginFile(ctx, "/mnt/fixture/main.json", 0x0210); e == nil {
		s.Logoff()
		t.Close()
		panic("unencrypted dialect could log in")
	} else {
		if t == nil {
			panic(e)
		}
		t.mu.Lock()
		rejected := t.denySession
		t.mu.Unlock()
		if !rejected {
			panic(fmt.Sprintf("unprotected dialect was not explicitly rejected by the server: %v", e))
		}
	}
	s, t, e := loginFile(ctx, "/mnt/fixture/main.json", 0x0311)
	must(e)
	defer t.Close()
	defer s.Logoff()
	sh, e := s.Mount("happy")
	must(e)
	sh = sh.WithContext(ctx)
	defer sh.Umount()
	names, e := sh.ReadDir("团队 文件")
	must(e)
	if len(names) != 1 || names[0].Name() != "季度 报告.bin" {
		panic("exact directory title lost")
	}
	before, e := sh.ReadFile("团队 文件/季度 报告.bin")
	must(e)
	if !bytes.Equal(before, []byte{9, 0xff, 0, 0x80}) {
		panic("wrong bytes")
	}
	refusal(sh.WriteFile("团队 文件/季度 报告.bin", []byte("should be rejected"), 0600))
	after, e := sh.ReadFile("团队 文件/季度 报告.bin")
	must(e)
	if !bytes.Equal(before, after) {
		panic("bytes changed")
	}
	denyTree := func(session *smb2.Session, wire *tap, share string) {
		wire.mu.Lock()
		previous := wire.encrypted
		wire.mu.Unlock()
		unexpectedShare, err := session.Mount(share)
		if err == nil {
			unexpectedShare.Umount()
			panic("a separate account mounted an unapproved share")
		}
		refusal(err)
		wire.mu.Lock()
		now := wire.encrypted
		wire.mu.Unlock()
		if now[0] <= previous[0] || now[1] <= previous[1] {
			panic("cross-share denial had no encrypted remote request and response")
		}
	}
	denyTree(s, t, "team-files")
	t.mu.Lock()
	enc := t.encrypted
	required, dialect := t.required, t.dialect
	t.mu.Unlock()
	if !required || dialect != 0x0311 || enc[0] < 3 || enc[1] < 3 {
		panic(fmt.Sprintf("wire not encrypted both ways: %v %v %x", enc, required, dialect))
	}
	alt, tw, e := loginFile(ctx, "/mnt/fixture/team.json", 0x0311)
	must(e)
	defer tw.Close()
	defer alt.Logoff()
	th, e := alt.Mount("team-files")
	must(e)
	defer th.Umount()
	b, e := th.WithContext(ctx).ReadFile("witness.bin")
	must(e)
	if string(b) != "second separate share bytes" {
		panic("other authorized share failed")
	}
	denyTree(alt, tw, "happy")
	fmt.Println("NATIVE-SMB-LAN-ENCRYPTION-EXACT-READ-ACL-PASS")
}
