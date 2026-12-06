//go:build linux

package cloudstorage

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestBaiduCallbackRelayOnlyLoopbackAndPrivateSocket(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("relay requires a non-root service UID")
	}
	dir, err := os.MkdirTemp("", "baidu-cb.")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if !validBaiduRelayDir(dir) {
		t.Fatal("private directory refused")
	}
	shared := filepath.Join(dir, "shared")
	if os.Mkdir(shared, 0755) != nil || validBaiduRelayDir(shared) {
		t.Fatal("shared directory admitted")
	}
	link := filepath.Join(dir, "alias")
	if os.Symlink(dir, link) != nil || validBaiduRelayDir(link) {
		t.Fatal("directory alias admitted")
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	cb := "http://" + net.JoinHostPort(host, port) + "/baidu/oauth"
	if _, err := NewBaiduRelayedDirectoryBrowser("fixture-baidu", "fixture-secret", "http://localhost:"+port+"/baidu/oauth", "/approved", dir); err == nil {
		t.Fatal("relay accepted nonliteral callback host")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- RunBaiduCallbackRelay(ctx, dir, cb) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("relay goroutine not stopped")
		}
	}()
	h := &http.Client{Timeout: time.Second, Transport: &http.Transport{}}
	var status int
	for start := time.Now(); time.Since(start) < 3*time.Second; {
		resp, err := h.Get(cb + "?state=inactive")
		if err == nil {
			status = resp.StatusCode
			resp.Body.Close()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if status != http.StatusServiceUnavailable {
		t.Fatal("inactive callback should be unavailable", status)
	}
	for _, u := range []string{"http://" + net.JoinHostPort(host, port) + "/other", "http://" + net.JoinHostPort(host, port) + "/baidu/%6fauth"} {
		resp, err := h.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("unexpected route status %d", resp.StatusCode)
		}
	}
	alternate, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.2", port), 150*time.Millisecond)
	if err == nil {
		alternate.Close()
		t.Fatal("callback accepted a different IPv4 address")
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Logf("interface inventory unavailable: %v; alternate loopback denied, real Docker host and peer still require an Engine", err)
		return
	}
	probes := 0
	for _, addr := range addrs {
		ip, _, err := net.ParseCIDR(addr.String())
		if err != nil || ip.To4() == nil || ip.IsLoopback() || !ip.IsGlobalUnicast() {
			continue
		}
		probes++
		conn, err := net.DialTimeout("tcp4", net.JoinHostPort(ip.String(), port), 150*time.Millisecond)
		if err == nil {
			conn.Close()
			t.Fatal("callback accepted a non-loopback connection")
		}
	}
	if probes == 0 {
		t.Log("no non-loopback IPv4 configured; actual host+bridge isolation requires a Docker runtime")
	}
}

func TestBaiduRelayRecoveryLockAndUnexpectedEntry(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires a non-root service UID")
	}
	dir, err := os.MkdirTemp("", "baidu-lock.")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	first, err := lockBaiduRelayDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := lockBaiduRelayDirectory(dir); err == nil {
		_ = second.Close()
		t.Fatal("parallel app acquired callback lock")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := lockBaiduRelayDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = again.Close()
	path := filepath.Join(dir, "oauth.sock")
	if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if listener, err := openBaiduRelaySocket(dir); err == nil {
		_ = listener.Close()
		t.Fatal("unexpected regular file accepted")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "keep" {
		t.Fatalf("file touched: %q %v", got, err)
	}
}

func TestBaiduRelayRecoversStaleKernelSocket(t *testing.T) {
	if os.Getenv("HAPPY_TEST_BAIDU_REAL_SOCKET") != "1" {
		t.Skip("requires an owned Linux Unix socket runtime")
	}
	if os.Geteuid() == 0 {
		t.Fatal("requires a non-root service UID")
	}
	dir, err := os.MkdirTemp("", "baidu-stale.")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "oauth.sock")
	old, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	old.SetUnlinkOnClose(false)
	defer old.Close()
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if l, err := openBaiduRelaySocket(dir); err == nil {
		_ = l.Close()
		t.Fatal("live legacy listener was replaced")
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatal("stale socket node not retained", err)
	}
	fresh, err := openBaiduRelaySocket(dir)
	if err != nil {
		t.Fatal("fresh listener refused after stale node", err)
	}
	defer fresh.Close()
	if l, err := openBaiduRelaySocket(dir); err == nil {
		_ = l.Close()
		t.Fatal("live replacement was not exclusive")
	}
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}

func TestBaiduRelayLockReleasedAfterAppAbruptExit(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires a non-root service UID")
	}
	if dir := os.Getenv("HAPPY_TEST_BAIDU_CHILD_LOCK_DIR"); dir != "" {
		lock, err := lockBaiduRelayDirectory(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		if _, err := os.Stdout.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(15 * time.Second)
		return
	}
	dir, err := os.MkdirTemp("", "baidu-crash.")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	cmd := exec.Command(os.Args[0], "-test.run=^TestBaiduRelayLockReleasedAfterAppAbruptExit$")
	cmd.Env = append(os.Environ(), "HAPPY_TEST_BAIDU_CHILD_LOCK_DIR="+dir)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	got := make(chan byte, 1)
	go func() {
		var b [1]byte
		_, _ = io.ReadFull(out, b[:])
		got <- b[0]
	}()
	select {
	case n := <-got:
		if n != 1 {
			t.Fatal("child did not acquire lock")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("child did not reach ready state")
	}
	if l, err := lockBaiduRelayDirectory(dir); err == nil {
		_ = l.Close()
		t.Fatal("another process acquired a live lock")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	waited = true
	if err == nil {
		t.Fatal("child unexpectedly completed normally")
	}
	l, err := lockBaiduRelayDirectory(dir)
	if err != nil {
		t.Fatal("lock unavailable after abrupt exit", err)
	}
	_ = l.Close()
}
