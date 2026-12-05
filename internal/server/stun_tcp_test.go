package server

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/core"
)

func TestSTUNTCPManagementConfirmsSingleRealBinding(t *testing.T) {
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	address := listener.Addr().String()
	accepted := make(chan string, 1)
	observed := make(chan string, 1)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		accepted <- c.RemoteAddr().String()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		var request [28]byte
		if _, err = io.ReadFull(c, request[:]); err != nil ||
			binary.BigEndian.Uint16(request[:2]) != 1 || binary.BigEndian.Uint16(request[2:4]) != 8 ||
			binary.BigEndian.Uint32(request[4:8]) != 0x2112a442 ||
			binary.BigEndian.Uint32(request[24:]) != crc32.ChecksumIEEE(request[:20])^0x5354554e {
			return
		}
		peer := c.RemoteAddr().(*net.TCPAddr)
		b := make([]byte, 32)
		binary.BigEndian.PutUint16(b[:2], 0x0101)
		binary.BigEndian.PutUint16(b[2:4], 12)
		copy(b[4:20], request[4:20])
		copy(b[20:26], []byte{0, 0x20, 0, 8, 0, 1})
		binary.BigEndian.PutUint16(b[26:28], uint16(peer.Port)^0x2112)
		for i, ip := range peer.IP.To4() {
			b[28+i] = ip ^ request[4+i]
		}
		if _, err = c.Write(b[:12]); err != nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
		if _, err = c.Write(b[12:]); err == nil {
			observed <- peer.String()
		}
	}()
	s := setup(t)
	cookie := login(t, s)
	profile := fmt.Sprintf(`{"kind":"stun","name":"tcp-check","enabled":true,"stun":{"server":%q,"timeoutMs":1500,"attempts":1,"transport":"tcp"}}`, address)
	if w := request(s, "POST", "/api/preview", strings.Replace(profile, `"attempts":1`, `"attempts":2`, 1), cookie); w.Code != 400 {
		t.Fatal("TCP must not retransmit", w.Code)
	}
	w := request(s, "POST", "/api/preview", profile, cookie)
	var cfg core.Plan
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &cfg) != nil {
		t.Fatalf("TCP profile preview: %d %s", w.Code, w.Body)
	}
	if w = request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"tcp-config","confirm":true}`, cfg.ID), cookie); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	w = request(s, "POST", "/api/stun/probe-preview", `{"name":"tcp-check"}`, cookie)
	var plan core.Plan
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &plan) != nil || !strings.Contains(w.Body.String(), `"transport":"tcp"`) {
		t.Fatalf("TCP probe review: %d %s", w.Code, w.Body)
	}
	execute := fmt.Sprintf(`{"planId":%q,"key":"tcp-receipt","confirm":true}`, plan.ID)
	if w = request(s, "POST", "/api/stun/probe-execute", strings.Replace(execute, "true", "false", 1), cookie); w.Code != 400 {
		t.Fatal(w.Body.String())
	}
	select {
	case <-accepted:
		t.Fatal("TCP contacted before probe confirmation")
	case <-time.After(30 * time.Millisecond):
	}
	w = request(s, "POST", "/api/stun/probe-execute", execute, cookie)
	var job core.Job
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &job) != nil {
		t.Fatal(w.Body.String())
	}
	var actual string
	select {
	case actual = <-observed:
	case <-time.After(3 * time.Second):
		t.Fatal("fixture did not receive real TCP Binding")
	}
	for until := time.Now().Add(3 * time.Second); time.Now().Before(until); {
		w = request(s, "POST", "/api/stun/probe-result", fmt.Sprintf(`{"jobId":%q}`, job.ID), cookie)
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &job) != nil {
			t.Fatal(w.Body.String())
		}
		if job.Status != "running" {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if job.Status != "succeeded" || job.STUN == nil || job.STUN.Mapped != actual || job.STUN.Scope != "loopback-only" ||
		job.STUN.Attempts != 1 || !strings.Contains(w.Body.String(), `"transport":"tcp"`) {
		t.Fatal(job, w.Body.String())
	}
	w = request(s, "POST", "/api/stun/probe-execute", execute, cookie)
	var replay core.Job
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &replay) != nil || replay.ID != job.ID || replay.Status != "succeeded" {
		t.Fatal("did not return the original receipt", w.Body.String())
	}
}
