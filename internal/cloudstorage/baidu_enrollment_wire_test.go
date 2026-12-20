package cloudstorage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func ownedBaiduEnrollmentWire(t *testing.T) []byte {
	t.Helper()
	profile := []byte(`{"version":1,"clientId":"owned-fixture","folder":"/approved","callback":"http://127.0.0.1:8902/baidu/oauth"}`)
	key := []byte("owned-fixture-app-key")
	pin := func(b []byte) string {
		h := sha256.Sum256(b)
		return hex.EncodeToString(h[:])
	}
	raw, err := json.Marshal(baiduEnrollmentWire{
		Version: 1, Selection: strings.Repeat("A", 43),
		Profile: profile, AppKey: key, ProfileSHA: pin(profile), AppSHA: pin(key),
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestOwnedBaiduEnrollmentPipe(t *testing.T) {
	raw := ownedBaiduEnrollmentWire(t)
	var staged atomic.Int32
	stage := func(ctx context.Context, selection string, p BaiduManagedReadOnlyMaterial) bool {
		if ctx.Err() != nil || selection != strings.Repeat("A", 43) || p.ClientID != "owned-fixture" ||
			p.Folder != "/approved" || p.Secret != "owned-fixture-app-key" {
			t.Error("wrong local enrollment frame reached provider staging")
			return false
		}
		return staged.Add(1) == 1
	}
	check := func(frame []byte, want string) {
		t.Helper()
		host, app := net.Pipe()
		defer host.Close()
		if err := host.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		go serveBaiduEnrollmentPipe(t.Context(), app, stage)
		if err := writeBaiduEnrollmentFrame(host, frame); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(io.LimitReader(host, 24))
		if err != nil || string(got) != want {
			t.Fatalf("enrollment reply = %q, err = %v", got, err)
		}
	}
	check(bytes.Replace(raw, []byte(`"version":1`), []byte(`"Version":1,"version":1`), 1), "inactive\n")
	check(bytes.Replace(raw, []byte(`"appKeySha256":"`), []byte(`"appKeySha256":"0000`), 1), "inactive\n")
	check(append(bytes.Clone(raw), []byte(` {}`)...), "inactive\n")
	if staged.Load() != 0 {
		t.Fatal("invalid frames called the staging function")
	}
	check(raw, "staged\n")
	check(raw, "inactive\n")
	if staged.Load() != 2 {
		t.Fatal("expected one accepted attempt and one exact replay refusal")
	}
}

func TestOwnedBaiduEnrollmentFrameLength(t *testing.T) {
	for _, bad := range [][]byte{{}, bytes.Repeat([]byte("X"), baiduEnrollmentLimit+1)} {
		var b bytes.Buffer
		if writeBaiduEnrollmentFrame(&b, bad) == nil || b.Len() != 0 {
			t.Fatal("invalid frame wrote bytes")
		}
	}
	for _, bad := range [][]byte{{0, 0}, {0, 0, 0, 0}, {0, 0, 0, 5, 'n'}, {255, 255, 255, 255}} {
		if raw, err := readBaiduEnrollmentFrame(bytes.NewReader(bad)); err == nil || raw != nil {
			t.Fatal("read an invalid frame")
		}
	}
}
