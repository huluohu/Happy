package native

import (
	"bufio"
	"encoding/binary"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func baiduTestRootRoster(items ...string) []byte {
	// Eight preceding bytes of the variant body, then array size and four
	// alignment bytes. No libdbus or real daemon needed for packet fixture.
	data := make([]byte, 8)
	for i := 0; i < len(items); i += 2 {
		data = baiduDBusPad(data, 8)
		data = baiduDBusString(data, items[i])
		data = baiduDBusString(baiduDBusPad(data, 4), items[i+1])
	}
	binary.LittleEndian.PutUint32(data[:4], uint32(len(data)-8))
	return data
}

func TestBaiduRootWitnessOwnedRosterUsesSameSocket(t *testing.T) {
	profile := "/etc/happy/credentials/baidu/profile.json"
	key := "/etc/happy/credentials/baidu/app-key"
	for _, mode := range []string{"exact", "missing", "duplicate", "wrong path", "encrypted", "named import", "glob import", "sender", "serial"} {
		t.Run(mode, func(t *testing.T) {
			c, s := baiduOwnedBroker(t, syscall.SOCK_STREAM)
			_ = c.SetDeadline(time.Now().Add(500 * time.Millisecond))
			_ = s.SetDeadline(time.Now().Add(500 * time.Millisecond))
			type item struct {
				key, sig string
				raw      []byte
			}
			writes := []item{
				{"LoadCredential", "a(ss)", baiduTestRootRoster(baiduProfileLeaf, profile, baiduAppKeyLeaf, key)},
				{"LoadCredentialEncrypted", "a(ss)", baiduTestRootRoster()},
				{"ImportCredentialEx", "a(ss)", baiduTestRootRoster()},
				{"ImportCredential", "as", make([]byte, 4)},
			}
			switch mode {
			case "missing":
				writes[0].raw = baiduTestRootRoster(baiduProfileLeaf, profile)
			case "duplicate":
				writes[0].raw = baiduTestRootRoster(baiduProfileLeaf, profile, baiduProfileLeaf, profile)
			case "wrong path":
				writes[0].raw = baiduTestRootRoster(baiduProfileLeaf, profile, baiduAppKeyLeaf, "/not-approved")
			case "encrypted":
				writes[1].raw = baiduTestRootRoster(baiduAppKeyLeaf, key)
			case "named import":
				writes[2].raw = baiduTestRootRoster(baiduAppKeyLeaf, key)
			case "glob import":
				writes[3].raw = binary.LittleEndian.AppendUint32(nil, 12)
			}
			done := make(chan bool, 1)
			go func() {
				complete := false
				defer func() { _ = s.Close(); done <- complete }()
				for i, row := range writes {
					h := make([]byte, 16)
					if _, err := io.ReadFull(s, h); err != nil {
						return
					}
					serial := binary.LittleEndian.Uint32(h[8:12])
					head, n := binary.LittleEndian.Uint32(h[12:16]), binary.LittleEndian.Uint32(h[4:8])
					if serial != uint32(i+6) || head > 1024 || n > 256 {
						return
					}
					body := make([]byte, int((head+7)&^7)+int(n))
					if _, err := io.ReadFull(s, body); err != nil || !strings.Contains(string(body), row.key+"\x00") {
						return
					}
					sender := ":1.7"
					if mode == "sender" {
						sender = ":1.8"
					}
					if mode == "serial" {
						serial++
					}
					v := append(append([]byte{byte(len(row.sig))}, row.sig...), 0)
					frame := baiduUnitWireFixture(serial, sender, "v", append(baiduDBusPad(v, 4), row.raw...))
					if _, err := s.Write(frame); err != nil {
						return
					}
				}
				complete = true
			}()
			b := baiduFixedUnitBroker{c: c, r: bufio.NewReader(baiduBusNoDescriptors{c}), ctx: t.Context(), manager: ":1.7", client: ":1.2", serial: 5}
			got := b.baiduLoadedCredentialSources()
			_ = c.Close()
			all := <-done
			if got != (mode == "exact") || got && !all {
				t.Fatal("unexpected admitted credential source roster")
			}
		})
	}
}

func TestBaiduRootWitnessKernelSelfAndNoCallerIdentity(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "/untrusted")
	t.Setenv("INVOCATION_ID", strings.Repeat("f", 32))
	t.Setenv("MAINPID", "1")
	w, ok := baiduReadRootProc(uint32(os.Getpid()), "")
	if !ok || w.Actor.PID != uint32(os.Getpid()) || w.Actor.UID != uint32(os.Geteuid()) ||
		w.Actor.GID != uint32(os.Getegid()) || w.Actor.Start == 0 || w.MountNSInode == 0 {
		t.Fatal("no actual self witness")
	}
	if _, ok := baiduReadRootProc(0, ""); ok {
		t.Fatal("nonprocess accepted")
	}
	if _, _, ok := baiduProcActor("Uid:\t1\t2\t1\t1\nGid:\t3\t3\t3\t3\n"); ok {
		t.Fatal("transitional actor accepted")
	}
}

func TestBaiduRootWitnessUnitNeverFetchesInlineCredentialBytes(t *testing.T) {
	unit := "[Service]\nLoadCredential=baidu-profile:/etc/happy/credentials/baidu/profile.json\nLoadCredential=baidu-app-key:/etc/happy/credentials/baidu/app-key\n"
	if !baiduExactCredentialUnitText([]byte(unit)) {
		t.Fatal("fixed reviewed unit stanza refused")
	}
	for _, extra := range []string{"SetCredential=unused:synthetic-only\n", "ImportCredential=*\n", "LoadCredential=extra:/var/elsewhere\n", "LoadCredential=\\\n"} {
		if baiduExactCredentialUnitText([]byte(unit + extra)) {
			t.Fatal("non-reviewed credential directive admitted")
		}
	}
}
