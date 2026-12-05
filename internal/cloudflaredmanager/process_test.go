//go:build linux

package cloudflaredmanager

import (
	"bufio"
	"context"
	"fmt"
	"golang.org/x/sys/unix"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"
)

// This self-test child is only a process fixture, never a substitute connector.
func TestManagedProcessOwnedFixture(t *testing.T) {
	if os.Getenv("HAPPY_OWNED_PROCESS_FIXTURE") != "1" {
		return
	}
	mode := os.Getenv("HAPPY_OWNED_PROCESS_MODE")
	if mode == "exit" {
		os.Exit(0)
	}
	if mode == "orphan-pipe" {
		executable, e := os.Executable()
		if e != nil {
			os.Exit(5)
		}
		// exec succeeding is not a listening acknowledgement. Keep this direct
		// child alive until the orphan has opened its listener and reported its
		// address; the process manager can otherwise correctly kill it first.
		ready, notify, e := os.Pipe()
		if e != nil {
			os.Exit(7)
		}
		child := exec.Command(executable, "-test.run=^TestManagedProcessOwnedFixture$")
		child.Env = []string{"HAPPY_OWNED_PROCESS_FIXTURE=1", "HAPPY_OWNED_PROCESS_MODE=orphan-listener", "PATH="}
		child.ExtraFiles = []*os.File{os.NewFile(3, "fixture-control"), notify}
		child.Stdout = os.Stdout
		child.Stderr = os.Stderr
		if child.Start() != nil {
			os.Exit(6)
		}
		notify.Close()
		var ack [1]byte
		if e := ready.SetReadDeadline(time.Now().Add(2 * time.Second)); e != nil {
			os.Exit(8)
		}
		if n, e := ready.Read(ack[:]); n != len(ack) || e != nil || ack[0] != 1 {
			os.Exit(9)
		}
		ready.Close()
		child.Process.Release()
		os.Exit(0)
	}
	if mode == "ignore-term" || mode == "orphan-listener" {
		signal.Ignore(syscall.SIGTERM)
	}
	if mode == "flood" {
		for {
			fmt.Fprint(os.Stdout, strings.Repeat("synthetic-output-not-a-secret", 4096))
		}
	}
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		os.Exit(3)
	}
	control := os.NewFile(3, "fixture-control")
	if _, e = fmt.Fprintln(control, l.Addr().String()); e != nil {
		os.Exit(10)
	}
	control.Close()
	if mode == "orphan-listener" {
		notify := os.NewFile(4, "orphan-ready")
		if _, e = notify.Write([]byte{1}); e != nil {
			os.Exit(11)
		}
		notify.Close()
	}
	server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "owned-fixture") })}
	if server.Serve(l) != nil {
		os.Exit(4)
	}
	os.Exit(0)
}
func ownedProcessFactory(t *testing.T, mode string) (func(context.Context) *exec.Cmd, *os.File) {
	t.Helper()
	reader, writer, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { reader.Close(); writer.Close() })
	executable, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	return func(ctx context.Context) *exec.Cmd {
		cmd := exec.CommandContext(ctx, executable, "-test.run=^TestManagedProcessOwnedFixture$")
		cmd.Env = []string{"HAPPY_OWNED_PROCESS_FIXTURE=1", "HAPPY_OWNED_PROCESS_MODE=" + mode, "PATH="}
		cmd.ExtraFiles = []*os.File{writer}
		return cmd
	}, reader
}
func fixtureAddress(t *testing.T, r *os.File) string {
	t.Helper()
	if e := r.SetReadDeadline(time.Now().Add(3 * time.Second)); e != nil {
		t.Fatal(e)
	}
	address, e := bufio.NewReader(r).ReadString('\n')
	if e != nil {
		t.Fatal(e)
	}
	return strings.TrimSpace(address)
}
func TestManagedProcessRealLoopbackAndJoinedStop(t *testing.T) {
	factory, reader := ownedProcessFactory(t, "")
	p, e := startManaged(context.Background(), factory)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { p.Stop(context.Background()) })
	address := fixtureAddress(t, reader)
	client := &http.Client{Timeout: time.Second}
	response, e := client.Get("http://" + address)
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatal("fixture unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if e = p.Stop(ctx); e != nil {
		t.Fatal(e)
	}
	if !p.Status().Exited {
		t.Fatal("stop returned before wait joined")
	}
	if _, e = client.Get("http://" + address); e == nil {
		t.Fatal("owned listener survived stop")
	}
	if e = p.Stop(ctx); e != nil {
		t.Fatal("stop is not idempotent", e)
	}
}
func TestManagedProcessKillsIgnoringTermAndBoundsOutput(t *testing.T) {
	for _, mode := range []string{"ignore-term", "flood"} {
		t.Run(mode, func(t *testing.T) {
			factory, reader := ownedProcessFactory(t, mode)
			p, e := startManaged(context.Background(), factory)
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { p.Stop(context.Background()) })
			if mode == "ignore-term" {
				fixtureAddress(t, reader)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if mode == "flood" {
				select {
				case <-p.done:
				case <-ctx.Done():
					t.Fatal("output limit did not terminate child")
				}
			}
			if e = p.Stop(ctx); e != nil {
				t.Fatal(e)
			}
			if !p.Status().Exited {
				t.Fatal("unjoined child")
			}
			if mode == "flood" && p.Status().Code != "output_limit" {
				t.Fatal("output flood not classified", p.Status())
			}
			if strings.Contains(fmt.Sprintf("%+v", p.Status()), "synthetic-output") {
				t.Fatal("raw child output escaped")
			}
		})
	}
}
func TestManagedProcessCanceledAdmissionDoesNotBuildCommand(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if p, e := startManaged(ctx, func(context.Context) *exec.Cmd { t.Fatal("canceled admission built command"); return nil }); e == nil {
		p.Stop(context.Background())
		t.Fatal("canceled process admitted")
	}
	if _, e := startManaged(context.Background(), nil); e == nil {
		t.Fatal("nil command admitted")
	}
}

func TestManagedProcessStopDeadlineStillJoinsAndConcurrentStop(t *testing.T) {
	factory, reader := ownedProcessFactory(t, "ignore-term")
	p, e := startManaged(context.Background(), factory)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { p.Stop(context.Background()) })
	fixtureAddress(t, reader)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e = p.Stop(ctx); e != context.Canceled {
		t.Fatal("stop deadline lost", e)
	}
	done := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() {
			wait, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			done <- p.Stop(wait)
		}()
	}
	for i := 0; i < 8; i++ {
		if e := <-done; e != nil {
			t.Fatal("concurrent stop did not join", e)
		}
	}
	if !p.Status().Exited || p.Status().Code != "stopped" {
		t.Fatal("caller timeout abandoned child", p.Status())
	}
}
func TestManagedProcessParentCancellationStopsActualChild(t *testing.T) {
	factory, reader := ownedProcessFactory(t, "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p, e := startManaged(ctx, factory)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { p.Stop(context.Background()) })
	address := fixtureAddress(t, reader)
	cancel()
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
		t.Fatal("parent cancellation did not join child")
	}
	if p.Status().Code != "stopped" {
		t.Fatal("cancellation outcome", p.Status())
	}
	client := &http.Client{Timeout: time.Second}
	if response, e := client.Get("http://" + address); e == nil {
		response.Body.Close()
		t.Fatal("listener survived cancellation")
	}
}

func TestManagedProcessDescendantRetainingPipesDoesNotBlockJoin(t *testing.T) {
	factory, reader := ownedProcessFactory(t, "orphan-pipe")
	p, e := startManaged(context.Background(), factory)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { p.Stop(context.Background()) })
	address := fixtureAddress(t, reader)
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
		t.Fatal("descendant pipe blocked direct-child join")
	}
	if !p.Status().Exited {
		t.Fatal("direct child was not joined", p.Status())
	}
	client := &http.Client{Timeout: 100 * time.Millisecond}
	deadline := time.Now().Add(time.Second)
	for {
		response, e := client.Get("http://" + address)
		if e != nil {
			break
		}
		response.Body.Close()
		if time.Now().After(deadline) {
			t.Fatal("descendant listener survived group cleanup")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestManagedProcessObservesExitBeforeReap(t *testing.T) {
	factory, _ := ownedProcessFactory(t, "exit")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := factory(ctx)
	if e := prepareProcess(cmd); e != nil {
		t.Fatal(e)
	}
	cmd.WaitDelay = 500 * time.Millisecond
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	if e := awaitProcessExit(cmd); e != nil {
		t.Fatal(e)
	}
	var info unix.Siginfo
	if e := unix.Waitid(unix.P_PID, cmd.Process.Pid, &info, unix.WEXITED|unix.WNOWAIT|unix.WNOHANG, nil); e != nil {
		t.Fatal("exit observation reaped owned PID", e)
	}
	if e := cmd.Wait(); e != nil {
		t.Fatal(e)
	}
}
