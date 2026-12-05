package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/cloudsoda/go-smb2"
)

func checkScratch(addr, credential string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		return errors.New("fixture requires loopback")
	}
	raw, err := os.ReadFile(credential)
	if err != nil {
		return err
	}
	var ids struct{ Username, Password string }
	if json.Unmarshal(raw, &ids) != nil {
		return errors.New("bad fixture credential shape")
	}
	clear(raw)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	network, err := (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
	if err != nil {
		return err
	}
	defer network.Close()
	wire := &tap{Conn: network}
	dial := func(password string) *smb2.Dialer {
		return &smb2.Dialer{Negotiator: smb2.Negotiator{RequireMessageSigning: true, SpecifiedDialect: 0x0311},
			Initiator: &smb2.NTLMInitiator{User: ids.Username, Password: password}}
	}
	session, err := dial(ids.Password).DialConn(ctx, wire, addr)
	if err != nil {
		return fmt.Errorf("scratch login: %w", err)
	}
	defer session.Logoff()
	share, err := session.WithContext(ctx).Mount("happy-scratch")
	if err != nil {
		return fmt.Errorf("scratch mount: %w", err)
	}
	defer share.Umount()
	if files, e := share.ReadDir("."); e != nil || len(files) != 0 {
		return fmt.Errorf("new scratch not empty: %v", e)
	}
	name := "Trial_Data.bin"
	f, err := share.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return fmt.Errorf("create scratch file: %w", err)
	}
	defer f.Close()
	one := []byte{0, 255, 0, 1, 2, 3}
	two := []byte{7, 9, 0, 80}
	if n, e := f.WriteAt(one, 0); e != nil || n != len(one) {
		return fmt.Errorf("first signed write: %d %v", n, e)
	}
	if n, e := f.WriteAt(two, int64(len(one))); e != nil || n != len(two) {
		return fmt.Errorf("second signed write: %d %v", n, e)
	}
	want := append(bytes.Clone(one), two...)
	if _, e := f.WriteAt([]byte{42}, int64(len(want)+1)); e == nil {
		return errors.New("scratch accepted sparse write")
	}
	if e := f.Truncate(1<<20 + 1); e == nil {
		return errors.New("scratch accepted oversized allocation")
	}
	if e := f.Close(); e != nil {
		return e
	}
	if got, e := share.ReadFile("trial_data.BIN"); e != nil || !bytes.Equal(got, want) {
		return fmt.Errorf("wrong scratch bytes: %v", e)
	}
	if e := share.Mkdir("subfolder", 0700); e == nil {
		return errors.New("scratch accepted directory creation")
	}
	if e := share.Rename(name, "move.bin"); e == nil {
		return errors.New("scratch accepted rename")
	}
	if got, e := share.ReadFile(name); e != nil || !bytes.Equal(got, want) {
		return fmt.Errorf("rejected change altered scratch bytes: %v", e)
	}
	if e := share.Remove(name); e != nil {
		return fmt.Errorf("scratch local removal failed: %v", e)
	}
	if _, e := share.ReadFile(name); !errors.Is(e, os.ErrNotExist) {
		return fmt.Errorf("scratch removal did not delete data: %v", e)
	}
	if e := share.WriteFile("lost-after-stop.bin", want, 0600); e != nil {
		return fmt.Errorf("scratch restart data setup: %w", e)
	}
	if denied, e := dial(strings.Repeat("X", 40)).Dial(ctx, addr); e == nil {
		denied.Logoff()
		return errors.New("scratch admitted wrong credential")
	} else {
		var response *smb2.ResponseError
		if !errors.As(e, &response) || response.Code != 0xc000006d {
			return fmt.Errorf("wrong scratch denial: %w", e)
		}
	}
	wire.mu.Lock()
	signed := wire.required && wire.dialect == 0x0311 && wire.txSignedWrite && wire.rxSignedWrite && wire.txSignedRead && wire.rxSignedRead
	wire.mu.Unlock()
	if !signed {
		return errors.New("scratch transfer did not demonstrate signed SMB 3.1.1 on wire")
	}
	fmt.Println("Verified SMB 3.1.1 signed read and write, exact volatile bytes, hard limits and clean initial scratch")
	return nil
}

func checkWorkbench(addr, credential string, restart, review, revoke, retain, chinese, imported bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		return errors.New("fixture requires loopback")
	}
	raw, err := os.ReadFile(credential)
	if err != nil {
		return err
	}
	defer clear(raw)
	var ids struct{ Username, Password string }
	if json.Unmarshal(raw, &ids) != nil {
		return errors.New("bad fixture credential shape")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	network, err := (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
	if err != nil {
		return err
	}
	defer network.Close()
	wire := &tap{Conn: network}
	dial := smb2.Dialer{Negotiator: smb2.Negotiator{RequireMessageSigning: true, SpecifiedDialect: 0x0311},
		Initiator: &smb2.NTLMInitiator{User: ids.Username, Password: ids.Password}}
	session, err := dial.DialConn(ctx, wire, addr)
	if err != nil {
		return err
	}
	defer session.Logoff()
	nameOfShare := "happy-workbench"
	if review {
		nameOfShare = "happy-workbench-review"
	}
	share, err := session.WithContext(ctx).Mount(nameOfShare)
	if err != nil {
		return err
	}
	defer share.Umount()
	want := []byte{0, 250, 0, 44, 9, 39, 42}
	name, lookup := "Data_Bench.bin", "data_bench.BIN"
	if chinese {
		name, lookup = "审计 Q4.bin", "审计 q4.BIN"
	}
	if imported {
		name, lookup = "审计 Q4.bin", "审计 q4.BIN"
		want = []byte{0, 1, 255, 19, 7}
	}
	if !restart {
		f, err := share.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err != nil {
			return err
		}
		defer f.Close()
		for _, span := range [][2]int{{0, 3}, {3, len(want)}} {
			expected := want[span[0]:span[1]]
			if n, e := f.WriteAt(expected, int64(span[0])); e != nil || n != len(expected) {
				return fmt.Errorf("workbench positional write: %d %w", n, e)
			}
		}
		if err = f.Sync(); err != nil {
			return err
		}
		if err = f.Close(); err != nil {
			return err
		}
		if err = share.Rename(name, "moved.bin"); err == nil {
			return errors.New("workbench admitted unsupported rename")
		}
		if chinese {
			extra, e := share.OpenFile(lookup, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
			if e == nil {
				extra.Close()
				return errors.New("workbench created duplicate case spelling")
			}
			for _, invalid := range []string{"NUL .txt", "审计.bin ", "审计：Q4.bin"} {
				extra, e = share.OpenFile(invalid, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
				if e == nil {
					extra.Close()
					return errors.New("workbench created unsupported or ambiguous name")
				}
			}
		}
	}
	if review || chinese {
		list, e := share.ReadDir(".")
		if imported {
			prior, readErr := share.ReadFile("Keep.bin")
			if e != nil || len(list) != 2 || list[0].Name() != "Keep.bin" || list[1].Name() != name ||
				readErr != nil || string(prior) != "keep existing content" {
				return errors.New("imported snapshot did not retain exactly both expected names and prior bytes")
			}
		} else if e != nil || len(list) != 1 || list[0].Name() != name {
			return fmt.Errorf("review directory is not the copied workbench: %w", e)
		}
	}
	if review {
		for _, change := range []func() error{
			func() error { return share.WriteFile(name, []byte("must not replace"), 0600) },
			func() error { return share.WriteFile("must-not-create.bin", []byte("must not create"), 0600) },
			func() error { return share.Remove(name) },
			func() error { return share.Rename(name, "must-not-rename.bin") },
		} {
			err := change()
			var response *smb2.ResponseError
			if !errors.As(err, &response) || (response.Code != 0xc00000a2 && response.Code != 0xc0000022) {
				return fmt.Errorf("workbench review change not denied on server: %v", err)
			}
		}
	}
	got, err := share.ReadFile(lookup)
	if err != nil || !bytes.Equal(got, want) {
		return fmt.Errorf("workbench bytes changed (restart %t): %w", restart, err)
	}
	wire.mu.Lock()
	signed := wire.required && wire.dialect == 0x0311 && wire.txSignedRead && wire.rxSignedRead &&
		(restart || wire.txSignedWrite && wire.rxSignedWrite)
	wire.mu.Unlock()
	if !signed {
		return errors.New("workbench did not show signed SMB 3.1.1 on wire")
	}
	if revoke || retain {
		fmt.Println("signed session ready")
		var command string
		if _, err := fmt.Fscan(os.Stdin, &command); err != nil || command != "check" {
			return errors.New("revocation witness signal missing")
		}
		got, err := share.ReadFile(name)
		if retain {
			if err != nil || !bytes.Equal(got, want) {
				return fmt.Errorf("independent signed session lost original bytes: %w", err)
			}
			fmt.Println("existing signed session retained exact bytes")
			return nil
		}
		if err == nil {
			return errors.New("existing signed session survived credential revocation")
		}
		fmt.Println("existing signed session closed")
		return nil
	}
	if review {
		fmt.Println("Verified signed read-only workbench review with original bytes and server write denials")
	} else {
		fmt.Printf("Verified exact signed workbench bytes, restart=%t\n", restart)
	}
	return nil
}
