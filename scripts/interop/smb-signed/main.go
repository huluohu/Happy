package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cloudsoda/go-smb2"
)

type tap struct {
	net.Conn
	mu                                     sync.Mutex
	r, w                                   []byte
	txSignedRead, rxSignedRead             bool
	txSignedWrite, rxSignedWrite           bool
	txSignedRename, rxSignedSetInfoSuccess bool
	required                               bool
	rxSignedTreeDenied                     bool
	dialect                                uint16
}

func (t *tap) feed(body []byte, in bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	buf := &t.w
	if in {
		buf = &t.r
	}
	*buf = append(*buf, body...)
	for len(*buf) >= 4 {
		n := int(binary.BigEndian.Uint32((*buf)[:4]))
		if n < 64 || n > 8<<20 || len(*buf) < n+4 {
			return
		}
		b := (*buf)[4 : n+4]
		if bytes.Equal(b[:4], []byte("\xfeSMB")) {
			cmd := binary.LittleEndian.Uint16(b[12:14])
			flags := binary.LittleEndian.Uint32(b[16:20])
			if in && cmd == 0 && len(b) >= 70 {
				t.required = binary.LittleEndian.Uint16(b[66:68])&2 != 0
				t.dialect = binary.LittleEndian.Uint16(b[68:70])
			}
			if in && cmd == 3 && flags&8 != 0 && binary.LittleEndian.Uint32(b[8:12]) == 0xc0000022 {
				t.rxSignedTreeDenied = true
			}
			if cmd == 9 && flags&8 != 0 {
				if in {
					t.rxSignedWrite = true
				} else {
					t.txSignedWrite = true
				}
			}
			if cmd == 17 && flags&8 != 0 {
				if in && binary.LittleEndian.Uint32(b[8:12]) == 0 {
					t.rxSignedSetInfoSuccess = true
				} else if !in && len(b) >= 68 && b[66] == 1 && b[67] == 10 {
					t.txSignedRename = true
				}
			}
			if cmd == 8 && flags&8 != 0 {
				if in {
					t.rxSignedRead = true
				} else {
					t.txSignedRead = true
				}
			}
		}
		*buf = (*buf)[n+4:]
	}
}
func (t *tap) Read(p []byte) (int, error) {
	n, e := t.Conn.Read(p)
	if n != 0 {
		t.feed(p[:n], true)
	}
	return n, e
}
func (t *tap) Write(p []byte) (int, error) {
	n, e := t.Conn.Write(p)
	if n != 0 {
		t.feed(p[:n], false)
	}
	return n, e
}

func check(addr, auth, original, shareName, deniedShare string, directory, chinese, accents bool) error {
	ctx, stop := context.WithTimeout(context.Background(), 6*time.Second)
	defer stop()
	host, _, e := net.SplitHostPort(addr)
	if e != nil || host != "127.0.0.1" {
		return errors.New("fixture requires a literal loopback address")
	}
	raw, e := os.ReadFile(auth)
	if e != nil {
		return e
	}
	var ids struct{ Username, Password string }
	if json.Unmarshal(raw, &ids) != nil {
		return errors.New("bad fixture credential shape")
	}
	clear(raw)
	originalBytes, e := os.ReadFile(original)
	if e != nil {
		return e
	}
	via, e := (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
	if e != nil {
		return e
	}
	defer via.Close()
	t := &tap{Conn: via}
	d := func(user, pw string) *smb2.Dialer {
		return &smb2.Dialer{Negotiator: smb2.Negotiator{RequireMessageSigning: true, SpecifiedDialect: 0x0311}, Initiator: &smb2.NTLMInitiator{User: user, Password: pw}}
	}
	session, e := d(ids.Username, ids.Password).DialConn(ctx, t, addr)
	if e != nil {
		return fmt.Errorf("signed SMB3.1.1 login failed: %w", e)
	}
	session = session.WithContext(ctx)
	defer session.Logoff()
	share, e := session.Mount(shareName)
	if e != nil {
		return e
	}
	share = share.WithContext(ctx)
	defer share.Umount()
	b, e := share.ReadFile("witness.bin")
	if e != nil || !bytes.Equal(b, originalBytes) {
		return fmt.Errorf("SMB bytes mismatch: %v", e)
	}
	t.mu.Lock()
	ok := t.required && t.dialect == 0x0311 && t.txSignedRead && t.rxSignedRead
	t.mu.Unlock()
	if !ok {
		return errors.New("negotiated 3.1.1 signing required and signed READ in both directions not observed")
	}
	if e = share.WriteFile("should-not-exist.bin", []byte("denied write"), 0600); e == nil {
		return errors.New("write accepted")
	}
	var resp *smb2.ResponseError
	if !errors.As(e, &resp) || (resp.Code != 0xc00000a2 && resp.Code != 0xc0000022) {
		return fmt.Errorf("write failure is not an access refusal: %v", e)
	}
	names, e := share.ReadDir(".")
	if e != nil {
		return fmt.Errorf("after write refusal: %w", e)
	}
	if directory {
		if len(names) != 2 {
			return errors.New("directory root inventory changed")
		}
		dirName, nestedName := "nested", "second.bin"
		if chinese {
			dirName, nestedName = "团队 文件", "季度 报告.bin"
		}
		if accents {
			dirName, nestedName = "Équipe privée", "Résumé.bin"
		}
		var listed bool
		for _, name := range names {
			if name.Name() == dirName && name.IsDir() {
				listed = true
			}
		}
		if !listed {
			return errors.New("nested directory not listed exactly")
		}
		nested := dirName + "/" + nestedName
		children, e := share.ReadDir(dirName)
		if e != nil || len(children) != 1 || children[0].Name() != nestedName {
			return fmt.Errorf("nested directory not exposed: %v", e)
		}
		got, e := share.ReadFile(nested)
		if e != nil || !bytes.Equal(got, []byte{9, 0xff, 0, 0x80}) {
			return fmt.Errorf("nested signed readback incorrect: %v", e)
		}
		if e := share.WriteFile(nested, []byte("overwrite denied"), 0600); !errors.As(e, &resp) || (resp.Code != 0xc00000a2 && resp.Code != 0xc0000022) {
			return fmt.Errorf("nested overwrite not refused: %v", e)
		}
		got, e = share.ReadFile(nested)
		if e != nil || !bytes.Equal(got, []byte{9, 0xff, 0, 0x80}) {
			return fmt.Errorf("nested source changed: %v", e)
		}
		if accents {
			for _, alias := range []string{"E\u0301QUIPE PRIVÉE/RE\u0301SUME\u0301.BIN", dirName + "/RÉSUMÉ.BIN"} {
				got, e := share.ReadFile(alias)
				if e != nil || !bytes.Equal(got, []byte{9, 0xff, 0, 0x80}) {
					return fmt.Errorf("accent alias readback incorrect: %v", e)
				}
			}
			if _, err := share.ReadFile(dirName + "/.DS_Store"); !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("Finder metadata was exposed or ambiguous: %v", err)
			}
			fmt.Println("Canonical and decomposed Latin SMB reads verified")
		} else if chinese {
			if _, err := share.ReadFile(dirName + "/.DS_Store"); !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("Finder metadata was exposed or ambiguous: %v", err)
			}
			fmt.Println("Chinese SMB directory listed and read; overwrite denied")
		} else {
			fmt.Println("Nested SMB directory listed and second exact file read; overwrite denied")
		}
	} else if len(names) != 1 || names[0].Name() != "witness.bin" {
		return errors.New("write altered the share")
	}
	if again, e := os.ReadFile(original); e != nil || !bytes.Equal(again, b) {
		return errors.New("source changed")
	}
	for _, bad := range []struct{ user, pw string }{{ids.Username, strings.Repeat("0", 48)}, {"unknown-user", ids.Password}} {
		refused, e := d(bad.user, bad.pw).Dial(ctx, addr)
		if e == nil {
			refused.Logoff()
			return errors.New("bad credentials admitted")
		}
		if !errors.As(e, &resp) || resp.Code != 0xc000006d {
			return fmt.Errorf("wrong account not denied at login: %w", e)
		}
	}
	if deniedShare != "" {
		unexpected, err := session.Mount(deniedShare)
		if err == nil {
			_ = unexpected.Umount()
			return errors.New("known share allowed a different share's account")
		}
		t.mu.Lock()
		deniedOnWire := t.rxSignedTreeDenied
		t.mu.Unlock()
		// Mount exposes fs.ErrPermission for this result; independently
		// require the signed wire status rather than any generic error.
		if !errors.Is(err, os.ErrPermission) || !deniedOnWire {
			return fmt.Errorf("share did not return signed access denied: %w", err)
		}
		fmt.Println("Known sibling share refused authenticated account")
	}
	fmt.Printf("Verified SMB3.1.1: signed request and response; SHA-256 %x; write denied, source unchanged, invalid credentials denied\n", sha256.Sum256(b))
	return nil
}
func main() {
	if len(os.Args) == 4 {
		switch os.Args[3] {
		case "managed-workspace-session":
			if err := checkManagedWorkspaceSession(os.Args[1], os.Args[2]); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		case "workbench-rename-initial", "workbench-rename-restart", "workbench-rename-audit":
			if err := checkWorkbenchRename(os.Args[1], os.Args[2], os.Args[3]); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		}
	}
	if len(os.Args) == 4 && strings.HasPrefix(os.Args[3], "workbench-") {
		mode := os.Args[3]
		switch mode {
		case "workbench-initial", "workbench-restart", "workbench-review", "workbench-writer-revoke", "workbench-review-revoke", "workbench-review-retain", "workbench-initial-chinese",
			"workbench-restart-chinese", "workbench-review-chinese", "workbench-review-import":
		default:
			os.Exit(2)
		}
		review := strings.HasPrefix(mode, "workbench-review")
		if err := checkWorkbench(os.Args[1], os.Args[2], !strings.HasPrefix(mode, "workbench-initial"), review, strings.HasSuffix(mode, "-revoke"),
			strings.HasSuffix(mode, "-retain"), strings.HasSuffix(mode, "-chinese"), mode == "workbench-review-import"); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 4 && os.Args[3] == "scratch" {
		if err := checkScratch(os.Args[1], os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 4 || len(os.Args) > 7 {
		os.Exit(2)
	}
	shareName, directory, chinese, accents := "happy", false, false, false
	if len(os.Args) >= 5 {
		if os.Args[4] != "directory" && os.Args[4] != "file" && os.Args[4] != "chinese-directory" && os.Args[4] != "accent-directory" {
			os.Exit(2)
		}
		chinese = os.Args[4] == "chinese-directory"
		accents = os.Args[4] == "accent-directory"
		directory = os.Args[4] == "directory" || chinese || accents
	}
	if len(os.Args) >= 6 {
		shareName = os.Args[5]
		if len(shareName) < 1 || len(shareName) > 24 ||
			strings.ContainsAny(shareName, "/\\:.$") {
			os.Exit(2)
		}
	}
	denied := ""
	if len(os.Args) == 7 {
		denied = os.Args[6]
		if len(denied) < 1 || len(denied) > 24 || strings.ContainsAny(denied, "/\\:.$") || denied == shareName {
			os.Exit(2)
		}
	}
	if e := check(os.Args[1], os.Args[2], os.Args[3], shareName, denied, directory, chinese, accents); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
