package adminsocket

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// shortDirectory keeps the socket path under the sun_path limit, which the
// testing temporary directories on macOS exceed.
func shortDirectory(t *testing.T) string {
	t.Helper()
	directory, e := os.MkdirTemp("", "happy-adm")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	return directory
}

func TestRoundTripReachesTheService(t *testing.T) {
	directory := shortDirectory(t)
	var askedUser, askedPassword string
	listener, e := Listen(directory, func(username, password string) (string, error) {
		askedUser, askedPassword = username, password
		return username, nil
	})
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	if name, e := Call(directory, "reader", "violet lantern river stone"); e != nil || name != "reader" {
		t.Fatalf("call: %q, %v", name, e)
	}
	if askedUser != "reader" || askedPassword != "violet lantern river stone" {
		t.Fatalf("the service saw %q/%q", askedUser, askedPassword)
	}
	info, e := os.Lstat(listener.Path())
	if e != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
		t.Fatalf("socket file: %v %v", info, e)
	}
}

func TestTheServiceAnswersWithTheCoreCode(t *testing.T) {
	directory := shortDirectory(t)
	listener, e := Listen(directory, func(string, string) (string, error) { return "", errors.New("identity_invalid") })
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	if _, e = Call(directory, "nobody", "violet lantern river stone"); e == nil || e.Error() != "identity_invalid" {
		t.Fatalf("refused reset: %v", e)
	}
}

func TestMismatchedConfirmationNeverReachesTheService(t *testing.T) {
	directory := shortDirectory(t)
	called := false
	listener, e := Listen(directory, func(string, string) (string, error) { called = true; return "reader", nil })
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	// Call always sends matching halves, so the wrong pair is made by hand.
	conn, e := net.DialTimeout("unix", filepath.Join(directory, SocketName), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	if _, e = conn.Write([]byte(`{"version":1,"op":"reset-password","username":"reader","newPassword":"a","confirmPassword":"b"}` + "\n")); e != nil {
		t.Fatal(e)
	}
	raw := make([]byte, 256)
	n, _ := conn.Read(raw)
	if string(raw[:n]) != "{\"code\":\"invalid_input\"}\n" {
		t.Fatalf("reply %q", raw[:n])
	}
	if called {
		t.Fatal("a mismatched pair reached the reset")
	}
}

func TestAStaleSocketOfAnEarlierRunIsReplaced(t *testing.T) {
	directory := shortDirectory(t)
	stale, e := net.Listen("unix", filepath.Join(directory, SocketName))
	if e != nil {
		t.Fatal(e)
	}
	if unix, ok := stale.(*net.UnixListener); ok {
		unix.SetUnlinkOnClose(false)
	}
	stale.Close()
	if _, e = os.Lstat(filepath.Join(directory, SocketName)); e != nil {
		t.Fatalf("the stale socket did not stay behind: %v", e)
	}
	listener, e := Listen(directory, func(string, string) (string, error) { return "reader", nil })
	if e != nil {
		t.Fatalf("a stale socket stopped the service: %v", e)
	}
	defer listener.Close()
	if name, e := Call(directory, "reader", "violet lantern river stone"); e != nil || name != "reader" {
		t.Fatalf("call: %q, %v", name, e)
	}
}

func TestSomethingElseAtTheSocketNameIsRefused(t *testing.T) {
	directory := shortDirectory(t)
	if e := os.WriteFile(filepath.Join(directory, SocketName), []byte("not a socket"), 0600); e != nil {
		t.Fatal(e)
	}
	listener, e := Listen(directory, func(string, string) (string, error) { return "reader", nil })
	if e == nil || listener != nil {
		t.Fatal("a foreign file was replaced")
	}
	if e.Error() != "admin_socket_path_taken" {
		t.Fatalf("refusal: %v", e)
	}
}

func TestCloseRemovesTheSocketAndStopsTheService(t *testing.T) {
	directory := shortDirectory(t)
	listener, e := Listen(directory, func(string, string) (string, error) { return "reader", nil })
	if e != nil {
		t.Fatal(e)
	}
	path := listener.Path()
	if e = listener.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("the socket file survived the close", e)
	}
	// A second Close is harmless, and the channel has drained.
	if e = listener.Close(); e != nil {
		t.Fatal(e)
	}
}

func TestAMissingDirectoryIsAnUnavailableSocket(t *testing.T) {
	if listener, e := Listen(filepath.Join(t.TempDir(), "absent"), func(string, string) (string, error) { return "reader", nil }); e == nil || listener != nil {
		t.Fatal("a socket was created in a missing directory", e)
	}
}

func TestAnUnanswerableRequestIsRefused(t *testing.T) {
	directory := shortDirectory(t)
	listener, e := Listen(directory, func(string, string) (string, error) { return "reader", nil })
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	for _, raw := range []string{
		`{"version":2,"op":"reset-password","username":"reader","newPassword":"a","confirmPassword":"a"}`,
		`{"version":1,"op":"something-else"}`,
		`not json at all`,
		``,
	} {
		conn, e := net.DialTimeout("unix", filepath.Join(directory, SocketName), time.Second)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = conn.Write([]byte(raw + "\n")); e != nil {
			t.Fatal(e)
		}
		raw2 := make([]byte, 256)
		n, e := conn.Read(raw2)
		conn.Close()
		if e != nil || string(raw2[:n]) != "{\"code\":\"invalid_input\"}\n" {
			t.Fatalf("%q: reply %q (%v)", raw, raw2[:n], e)
		}
	}
}

func TestADeepDataDirectoryStillGetsItsSocket(t *testing.T) {
	// A testing temporary directory is deep enough to exceed the socket path
	// limit; the data directory keeps the socket's name as a link to it.
	deep := filepath.Join(t.TempDir(), strings.Repeat("d", 60), strings.Repeat("e", 60), "data")
	if e := os.MkdirAll(deep, 0700); e != nil {
		t.Fatal(e)
	}
	listener, e := Listen(deep, func(string, string) (string, error) { return "reader", nil })
	if e != nil {
		t.Fatal("a deep directory stopped the socket:", e)
	}
	defer listener.Close()
	if _, e = Call(deep, "reader", "violet lantern river stone"); e != nil {
		t.Fatal(e)
	}
	// The command line's path is a link to the short bind.
	info, e := os.Lstat(filepath.Join(deep, SocketName))
	if e != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the long path is not a link: %v %v", info, e)
	}
	if e = listener.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Lstat(filepath.Join(deep, SocketName)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("the link survived the close", e)
	}
}
