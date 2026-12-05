package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/cloudsoda/go-smb2"
)

func checkWorkbenchRename(addr, credential, stage string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		return errors.New("rename fixture requires loopback")
	}
	raw, err := os.ReadFile(credential)
	if err != nil {
		return err
	}
	defer clear(raw)
	var login struct{ Username, Password string }
	if json.Unmarshal(raw, &login) != nil || login.Username == "" || login.Password == "" {
		return errors.New("invalid isolated fixture credential")
	}
	ctx, stop := context.WithTimeout(context.Background(), 8*time.Second)
	defer stop()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
	if err != nil {
		return err
	}
	defer c.Close()
	wire := &tap{Conn: c}
	d := smb2.Dialer{Negotiator: smb2.Negotiator{RequireMessageSigning: true, SpecifiedDialect: 0x0311},
		Initiator: &smb2.NTLMInitiator{User: login.Username, Password: login.Password}}
	session, err := d.DialConn(ctx, wire, addr)
	if err != nil {
		return fmt.Errorf("signed rename admission: %w", err)
	}
	defer session.Logoff()
	shareName := "happy-workbench"
	if stage == "workbench-rename-audit" {
		shareName = "happy-workbench-review"
	}
	share, err := session.WithContext(ctx).Mount(shareName)
	if err != nil {
		return fmt.Errorf("signed rename mount: %w", err)
	}
	defer share.Umount()
	const old = "审计 Q4.bin"
	const middle = "定稿 Q4.bin"
	const target = "定稿 q4.BIN"
	const keep = "Keep.bin"
	want := []byte{0, 255, 9, 19, 0, 251, 6, 69}
	kept := []byte("unrelated destination remains exact")
	if stage == "workbench-rename-initial" {
		other, err := (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
		if err == nil {
			secondCtx, cancel := context.WithTimeout(ctx, time.Second)
			second, secondErr := d.DialConn(secondCtx, other, addr)
			if second != nil {
				_ = second.Logoff()
			}
			_ = other.Close()
			cancel()
			if secondErr == nil {
				return errors.New("opt-in rename admitted a second simultaneous session")
			}
		}
		if e := share.WriteFile(old, want, 0600); e != nil {
			return fmt.Errorf("write seed: %w", e)
		}
		if e := share.WriteFile(keep, kept, 0600); e != nil {
			return fmt.Errorf("write occupied name: %w", e)
		}
		if e := share.Rename(old, "keep.BIN"); e == nil {
			return errors.New("rename unexpectedly replaced a case-equivalent occupied target")
		}
		if got, e := share.ReadFile(old); e != nil || !bytes.Equal(got, want) {
			return fmt.Errorf("refusal changed source: %w", e)
		}
		if e := share.Rename(old, middle); e != nil {
			return fmt.Errorf("signed rename refused: %w", e)
		}
		if e := share.Rename(middle, target); e != nil {
			return fmt.Errorf("case-only display rename refused: %w", e)
		}
	}
	if _, e := share.ReadFile(old); e == nil {
		return errors.New("old name still resolved")
	}
	rows, e := share.ReadDir(".")
	if e != nil || len(rows) != 2 || rows[0].Name() != keep || rows[1].Name() != target {
		return fmt.Errorf("unexpected durable directory spelling: %w", e)
	}
	if got, e := share.ReadFile(target); e != nil || !bytes.Equal(got, want) {
		return fmt.Errorf("renamed content changed: %w", e)
	}
	if got, e := share.ReadFile(keep); e != nil || !bytes.Equal(got, kept) {
		return fmt.Errorf("occupied destination content changed: %w", e)
	}
	if stage == "workbench-rename-audit" {
		err = share.Rename(target, "audit-writer-must-not-rename.bin")
		var rejected *smb2.ResponseError
		if !errors.As(err, &rejected) || (rejected.Code != 0xc00000a2 && rejected.Code != 0xc0000022) {
			return fmt.Errorf("read-only audit did not reject rename on server: %w", err)
		}
	}
	wire.mu.Lock()
	ok := wire.required && wire.dialect == 0x0311 && wire.txSignedRead && wire.rxSignedRead &&
		(stage != "workbench-rename-initial" || wire.txSignedWrite && wire.rxSignedWrite && wire.txSignedRename && wire.rxSignedSetInfoSuccess)
	wire.mu.Unlock()
	if !ok {
		return errors.New("SMB3.1.1 signing proof missing")
	}
	fmt.Println("Verified exact signed workbench rename", stage)
	return nil
}
