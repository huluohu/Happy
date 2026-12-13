//go:build linux

package frpingress

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Single-frame harness for the low-level lease tests only. The actual
// managed helper exclusively uses serveManagedReviewPipe.
func serveOrdinaryRetirePipe(ctx context.Context, m *ordinaryManager, s ordinaryScope, service ordinaryService, version uint64, request [32]byte, in, out *os.File) error {
	if ctx == nil || m == nil || in == nil || out == nil || ctx.Err() != nil {
		return ErrRetirementUnavailable
	}
	deadline, bounded := ctx.Deadline()
	if !bounded {
		return ErrRetirementUnavailable
	}
	i, ie := in.Stat()
	o, oe := out.Stat()
	if ie != nil || oe != nil || i.Mode()&os.ModeNamedPipe == 0 || o.Mode()&os.ModeNamedPipe == 0 || os.SameFile(i, o) ||
		in.SetReadDeadline(deadline) != nil || out.SetWriteDeadline(deadline) != nil {
		return ErrRetirementUnavailable
	}
	expected := ordinaryPipeSeal(s, service, version, request)
	var frame [33]byte
	n, e := io.ReadFull(in, frame[:])
	if n != len(expected) || e != io.ErrUnexpectedEOF || [32]byte(frame[:32]) != expected || ctx.Err() != nil {
		return ErrRetirementUnavailable
	}
	m.mu.Lock()
	a := m.authority
	m.mu.Unlock()
	var review *ordinaryGenerationReview
	if a != nil {
		review, e = a.reviewPipeTarget(service, version, request)
		if e != nil {
			return e
		}
	}
	return completeOrdinaryPipe(ctx, m, s, service, version, request, review, expected, out)
}

func TestOrdinaryPrivatePipePreservesOriginalSibling(t *testing.T) { testPrivatePipe(t, false) }
func TestOrdinaryPrivatePipeUsesRegisteredSibling(t *testing.T)    { testPrivatePipe(t, true) }
func testPrivatePipe(t *testing.T, managed bool) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	a, b := ordinaryService{1}, ordinaryService{2}
	s := ordinaryScope{owner: [32]byte{7}, boot: [32]byte{8}, uid: os.Geteuid()}
	p := ordinaryProfile{owner: s.owner, manifest: [32]byte{3}, helper: [32]byte{4}, services: []ordinaryService{a, b}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err = initOrdinary(root, p); err != nil {
		t.Fatal(err)
	}
	m, err := openOrdinary(ctx, root, p, s)
	if err != nil {
		t.Fatal(err)
	}
	pipe := func() (*os.File, *os.File) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close(); w.Close() })
		return r, w
	}
	pair := func() (net.Conn, net.Conn) {
		x, y := net.Pipe()
		t.Cleanup(func() { x.Close(); y.Close() })
		if dl, ok := ctx.Deadline(); ok {
			y.SetDeadline(dl)
		}
		return x, y
	}
	admissions := map[ordinaryService]func(net.Conn) *ordinaryLease{}
	if managed {
		routes := []ordinaryAuthorityRoute{{[32]byte{1}, a, [32]byte{2}}, {[32]byte{3}, b, [32]byte{4}}}
		seal, e := ordinaryAuthorityRoutesSeal(routes)
		if e != nil {
			t.Fatal(e)
		}
		pins := ordinaryAuthorityPins{s, [32]byte{11}, p.manifest, p.helper, seal}
		auth, e := newOrdinaryAuthority(m, pins, pins, routes, func(c *ordinaryControlEvidence) bool { return c.live == ctx })
		if e != nil {
			t.Fatal(e)
		}
		for _, row := range routes {
			admissions[row.service], e = auth.bind(row.route, &ordinaryControlEvidence{row.principal, row.route, ctx})
			if e != nil {
				t.Fatal(e)
			}
		}
	}
	bundles := func(id ordinaryService) (*ordinaryLease, net.Conn, net.Conn) {
		front, client := pair()
		work, target := pair()
		var l *ordinaryLease
		if managed {
			l = admissions[id](front)
			if l == nil || l.startWork(work, func() error { return nil }) != nil || !l.confirmStarted() {
				t.Fatal("missing confirmed work stream")
			}
		} else if l = m.admit(ctx, s, id, front); l == nil || !l.attach(ctx, work) {
			t.Fatal("controlled session not admitted")
		}
		// Only the handler-local connections are joined; IPC never touches payload.
		go io.Copy(work, front)
		return l, client, target
	}
	leaseA, clientA, targetA := bundles(a)
	leaseB, clientB, targetB := bundles(b)
	defer leaseB.finish()
	relay := func(payload byte) {
		write := make(chan error, 1)
		go func() { _, e := clientB.Write([]byte{payload}); write <- e }()
		got := []byte{0}
		if _, e := io.ReadFull(targetB, got); e != nil || got[0] != payload {
			t.Fatalf("B original session lost: %x, %v", got, e)
		}
		if e := <-write; e != nil {
			t.Fatal(e)
		}
	}
	relay(61)
	request := [32]byte{33}
	token := ordinaryPipeSeal(s, a, 1, request)
	invoke := func(frame []byte) (<-chan error, *os.File) {
		r, w := pipe()
		outR, outW := pipe()
		done := make(chan error, 1)
		go func() { defer outW.Close(); done <- serveOrdinaryRetirePipe(ctx, m, s, a, 1, request, r, outW) }()
		if _, e := w.Write(frame); e != nil {
			t.Fatal(e)
		}
		if e := w.Close(); e != nil {
			t.Fatal(e)
		}
		return done, outR
	}
	readReceipt := func(r *os.File) []byte {
		if e := r.SetReadDeadline(time.Now().Add(2 * time.Second)); e != nil {
			t.Fatal(e)
		}
		raw, e := io.ReadAll(io.LimitReader(r, 64))
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	// Exact framing and scope must be satisfied before any session closes.
	for _, bad := range [][]byte{token[:31], append(append([]byte(nil), token[:]...), 0), make([]byte, 32)} {
		done, reply := invoke(bad)
		if e := <-done; e == nil || len(readReceipt(reply)) != 0 {
			t.Fatal("bad request accepted")
		}
	}
	relay(62)
	done, reply := invoke(token[:])
	for _, c := range []net.Conn{clientA, targetA} {
		if _, e := c.Read(make([]byte, 1)); e != io.EOF {
			t.Fatalf("old A still open: %v", e)
		}
	}
	select {
	case e := <-done:
		t.Fatalf("returned before handler finished: %v", e)
	default:
	}
	relay(63)
	leaseA.finish()
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	want := ordinaryPipeReceipt(token, 2)
	if raw := readReceipt(reply); string(raw) != string(want[:]) {
		t.Fatalf("invalid exact positive receipt: %x", raw)
	}
	refused, _ := pair()
	if m.admit(ctx, s, a, refused) != nil {
		t.Fatal("fresh A admitted")
	}
	relay(64)
	duplicate, replayed := invoke(token[:])
	if e := <-duplicate; e == nil || len(readReceipt(replayed)) != 0 {
		t.Fatal("stale replay granted")
	}
	leaseB.finish()
	if e := m.close(ctx); e != nil {
		t.Fatal(e)
	}
}

func pinnedOrdinaryTestExecutable(t *testing.T) string {
	t.Helper()
	f, e := os.Open("/proc/self/exe")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	before, e := f.Stat()
	if e != nil || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > 64<<20 {
		t.Fatalf("unexpected fixture executable: %v", e)
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, before.Size()+1))
	after, ae := f.Stat()
	named, ne := os.Stat("/proc/self/exe")
	if e != nil || ae != nil || ne != nil || n != before.Size() || !os.SameFile(before, after) || !os.SameFile(before, named) ||
		before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		t.Fatalf("changed executable identity: %v %v %v", e, ae, ne)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestOrdinaryInheritedPipeAcrossExec(t *testing.T) {
	s := ordinaryScope{owner: [32]byte{7}, boot: [32]byte{8}, uid: os.Geteuid()}
	a, b := ordinaryService{1}, ordinaryService{2}
	req := [32]byte{4}
	if os.Getenv("HAPPY_TEST_ORDINARY_PIPE_CHILD") == "1" {
		if got := pinnedOrdinaryTestExecutable(t); got != os.Getenv("HAPPY_TEST_ORDINARY_PIPE_TEST_EXE") {
			t.Fatal("independently supplied exact fixture executable pin differs")
		}
		in, e := ordinaryInheritedPipe(3, false)
		if e != nil {
			t.Fatal(e)
		}
		defer in.Close()
		out, e := ordinaryInheritedPipe(4, true)
		if e != nil {
			t.Fatal(e)
		}
		defer out.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		root, e := os.OpenRoot(t.TempDir())
		if e != nil {
			t.Fatal(e)
		}
		defer root.Close()
		p := ordinaryProfile{owner: s.owner, manifest: [32]byte{12}, helper: [32]byte{13}, services: []ordinaryService{a, b}}
		if e := initOrdinary(root, p); e != nil {
			t.Fatal(e)
		}
		m, e := openOrdinary(ctx, root, p, s)
		if e != nil {
			t.Fatal(e)
		}
		if e := serveOrdinaryRetirePipe(ctx, m, s, a, 1, req, in, out); e != nil {
			t.Fatal(e)
		}
		if e := m.close(ctx); e != nil {
			t.Fatal(e)
		}
		return
	}
	inR, inW, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer inR.Close()
	defer inW.Close()
	outR, outW, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer outR.Close()
	defer outW.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestOrdinaryInheritedPipeAcrossExec$")
	cmd.Env = []string{"HAPPY_TEST_ORDINARY_PIPE_CHILD=1",
		"HAPPY_TEST_ORDINARY_PIPE_TEST_EXE=" + pinnedOrdinaryTestExecutable(t),
		"TMPDIR=" + os.TempDir(), "LANG=C"}
	cmd.ExtraFiles = []*os.File{inR, outW}
	var log strings.Builder
	cmd.Stdout = &log
	cmd.Stderr = &log
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	inR.Close()
	outW.Close()
	seal := ordinaryPipeSeal(s, a, 1, req)
	_, writeError := inW.Write(seal[:])
	inW.Close()
	readDeadline := outR.SetReadDeadline(time.Now().Add(2 * time.Second))
	raw, readError := io.ReadAll(io.LimitReader(outR, 41))
	waitError := cmd.Wait()
	expect := ordinaryPipeReceipt(seal, 2)
	if writeError != nil || readDeadline != nil || readError != nil || waitError != nil || string(raw) != string(expect[:]) {
		t.Fatalf("actual inherited control failed: write=%v deadline=%v read=%v wait=%v receipt=%x child=%s", writeError, readDeadline, readError, waitError, raw, log.String())
	}
}
