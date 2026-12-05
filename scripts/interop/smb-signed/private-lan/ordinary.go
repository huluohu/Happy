package main

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"time"
)

// Both ends are the fresh isolated native fixture. This witness never accepts
// arbitrary host/port inputs or opens any of the test appliance's host services.
func checkOrdinary(ctx context.Context, mode string) {
	const dir = "团队 文件"
	if mode == "ordinary-stopped" {
		recheck, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		c, e := dial(recheck, allowed)
		if e == nil {
			c.Close()
			panic("revoked listener still admitted TCP")
		}
		if recheck.Err() != nil {
			panic("no explicit refusal observed")
		}
		fmt.Println("ORDINARY-LISTENER-STOPPED")
		return
	}
	const draft = dir + "/Draft.bin"
	const final = dir + "/报告.bin"
	payload := bytes.Repeat([]byte("isolated encrypted SMB workspace\x00\xff\n"), 70000)
	reviewer := func() (*tap, func() error, func() ([]byte, error)) {
		session, wire, e := loginFile(ctx, "/mnt/fixture/reviewer.json", 0x0311)
		must(e)
		sh, e := session.Mount("project-files")
		must(e)
		return wire, func() error {
			return wire.Close()
		}, func() ([]byte, error) { return sh.WithContext(ctx).ReadFile(final) }
	}
	if mode == "ordinary-hold" {
		wire, closeSession, read := reviewer()
		defer closeSession()
		b, e := read()
		must(e)
		if !bytes.Equal(b, payload) {
			panic("held encrypted session did not read expected bytes")
		}
		requireEncrypted(wire)
		fmt.Println("ORDINARY-HOLD-ESTABLISHED")
		for i := 0; i < 95; i++ {
			time.Sleep(200 * time.Millisecond)
			if _, e := read(); e != nil {
				if ctx.Err() != nil {
					panic("held session timed out rather than observing closure")
				}
				fmt.Println("ORDINARY-HOLD-CLOSED-ON-REVOKE")
				return
			}
		}
		panic("reviewer retained access after revocation")
	}

	if mode == "ordinary-initial" {
		other, e := dial(ctx, denied)
		must(e)
		_ = other.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, e := other.Read(make([]byte, 8))
		other.Close()
		if n != 0 || e == nil || strings.Contains(e.Error(), "timeout") {
			panic("unapproved fixture peer was not disconnected")
		}
		old, wire, e := loginFile(ctx, "/mnt/fixture/writer.json", 0x0210)
		if old != nil || e == nil || wire == nil {
			panic("dialect below encrypted SMB was not refused")
		}
		wire.mu.Lock()
		refused := wire.denySession
		wire.mu.Unlock()
		if !refused {
			panic("expected server refusal at session admission")
		}
	}
	defaultSession, defaultWire, e := loginFile(ctx, "/mnt/fixture/main.json", 0x0311)
	must(e)
	defer defaultWire.Close()
	_, e = defaultSession.Mount("project-files")
	refusal(e)
	defaultShare, e := defaultSession.Mount("happy")
	must(e)
	refusal(defaultShare.WithContext(ctx).WriteFile("denied.bin", []byte("denied"), 0600))
	must(defaultShare.Umount())
	requireEncrypted(defaultWire)
	writer, wire, e := loginFile(ctx, "/mnt/fixture/writer.json", 0x0311)
	must(e)
	defer wire.Close()
	_, e = writer.Mount("happy")
	refusal(e)
	write, e := writer.Mount("project-files")
	must(e)
	w := write.WithContext(ctx)
	if mode == "ordinary-initial" {
		must(w.Mkdir(dir, 0700))
		must(w.WriteFile(draft, payload, 0600))
		must(w.Rename(draft, final))
	} else if mode != "ordinary-restart" {
		panic("unknown ordinary test mode")
	}
	got, e := w.ReadFile(final)
	must(e)
	if !bytes.Equal(got, payload) {
		panic("writer did not read original persisted bytes")
	}
	requireEncrypted(wire)
	// Close the writer before the reviewer performs the independently covered
	// read and denial operations. Different credentials bind on each transport.
	_ = write.Umount()
	_ = writer.Logoff()
	_ = wire.Close()
	session, rw, e := loginFile(ctx, "/mnt/fixture/reviewer.json", 0x0311)
	must(e)
	defer rw.Close()
	r, e := session.Mount("project-files")
	must(e)
	read := r.WithContext(ctx)
	list, e := read.ReadDir(dir)
	must(e)
	if len(list) != 1 || list[0].Name() != "报告.bin" {
		panic("persisted directory listing changed")
	}
	b, e := read.ReadFile(final)
	must(e)
	if !bytes.Equal(b, payload) {
		panic("reviewer's downloaded bytes differ")
	}
	refusal(read.WriteFile(dir+"/denied.bin", []byte("denied"), 0600))
	refusal(read.Rename(final, draft))
	refusal(read.Remove(final))
	b, e = read.ReadFile(final)
	must(e)
	if !bytes.Equal(b, payload) {
		panic("read-only denials changed original")
	}
	requireEncrypted(rw)
	fmt.Printf("ORDINARY-%s-ENCRYPTED-ROLE-AND-EXACT-BYTES-PASS\n", mode)
}
func requireEncrypted(wire *tap) {
	wire.mu.Lock()
	defer wire.mu.Unlock()
	if !wire.required || wire.dialect != 0x0311 || wire.encrypted[0] < 3 || wire.encrypted[1] < 3 {
		panic(fmt.Sprintf("signed encrypted wire evidence missing %v %t %x", wire.encrypted, wire.required, wire.dialect))
	}
}
