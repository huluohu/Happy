package dlnaservice

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

type blockingProvider struct {
	snap   Snapshot
	opened chan *blockingStream
}

func (p *blockingProvider) Snapshot(context.Context) (Snapshot, error) { return p.snap, nil }
func (p *blockingProvider) Open(context.Context, string, string) (ReadSeekCloser, error) {
	r := &blockingStream{closed: make(chan struct{}), reading: make(chan struct{})}
	p.opened <- r
	return r, nil
}

type blockingStream struct {
	closed, reading chan struct{}
	once, readOnce  sync.Once
}

func (r *blockingStream) Read([]byte) (int, error) {
	r.readOnce.Do(func() { close(r.reading) })
	<-r.closed
	return 0, io.ErrClosedPipe
}
func (r *blockingStream) Seek(off int64, whence int) (int64, error) {
	if whence == io.SeekEnd {
		return 10, nil
	}
	return off, nil
}
func (r *blockingStream) Close() error { r.once.Do(func() { close(r.closed) }); return nil }
func startBlocked(t *testing.T, adjust func(*Config)) (*Service, *blockingProvider) {
	t.Helper()
	p := &blockingProvider{snap: Snapshot{ApprovalID: "owner", Resources: []Resource{fixtureResource("one", "One", "video/mp4", "0123456789")}}, opened: make(chan *blockingStream, 16)}
	d, _ := Digest(p.snap)
	c := Config{DeviceID: "12345678-1234-1234-1234-123456789abc", FriendlyName: "Test", ApprovedShareID: "owner", ApprovedDigest: d, Limits: Limits{MaxConcurrent: 1, RequestTimeout: time.Second, IdleTimeout: 100 * time.Millisecond}}
	if adjust != nil {
		adjust(&c)
	}
	s, e := Start(context.Background(), c, p)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		ctx, c := context.WithTimeout(context.Background(), time.Second)
		defer c()
		if e := s.Close(ctx); e != nil {
			t.Error(e)
		}
	})
	return s, p
}
func waitClosed(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("resource did not close")
	}
}
func asyncGET(ctx context.Context, url string) <-chan error {
	done := make(chan error, 1)
	go func() {
		r, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
		resp, e := http.DefaultClient.Do(r)
		if e == nil {
			_, e = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		done <- e
	}()
	return done
}
func TestClientCancellationReclaimsActiveReader(t *testing.T) {
	s, p := startBlocked(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := asyncGET(ctx, s.Address()+"/media/one")
	r := <-p.opened
	waitClosed(t, r.reading)
	cancel()
	waitClosed(t, r.closed)
	select {
	case e := <-done:
		if !errors.Is(e, context.Canceled) {
			t.Fatalf("cancel result %v", e)
		}
	case <-time.After(time.Second):
		t.Fatal("cancel did not finish")
	}
}
func TestIdleTimeoutReclaimsBlockedReader(t *testing.T) {
	s, p := startBlocked(t, func(c *Config) { c.Limits.IdleTimeout = 20 * time.Millisecond })
	done := asyncGET(context.Background(), s.Address()+"/media/one")
	r := <-p.opened
	waitClosed(t, r.reading)
	waitClosed(t, r.closed)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("idle request hung")
	}
}
func TestConcurrentBudgetAndStopReclaimReader(t *testing.T) {
	s, p := startBlocked(t, func(c *Config) {
		// These timers cannot account for termination within the stop deadline.
		c.Limits.RequestTimeout = 10 * time.Second
		c.Limits.IdleTimeout = 5 * time.Second
	})
	done := asyncGET(context.Background(), s.Address()+"/media/one")
	r := <-p.opened
	waitClosed(t, r.reading)
	code, _, _ := request(t, "GET", s.Address()+"/description.xml", "", nil)
	if code != 503 {
		t.Fatalf("budget status %d", code)
	}
	select {
	case <-r.closed:
		t.Fatal("reader closed before stop")
	default:
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if e := s.Close(ctx); e != nil {
		t.Fatal(e)
	}
	select {
	case <-r.closed:
	default:
		t.Fatal("Close returned before joining the reader")
	}
	select {
	case <-s.Done():
	default:
		t.Fatal("Close returned before joining the service")
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("the blocked response completed successfully after stop")
		}
	case <-ctx.Done():
		t.Fatal("stop did not terminate client request", ctx.Err())
	}
	if conn, err := net.DialTimeout("tcp", s.listener.Addr().String(), time.Second); err == nil {
		conn.Close()
		t.Fatal("Close returned with a live HTTP listener")
	}
}
func TestClientACLAndHostAreNotManagementAuth(t *testing.T) {
	s, _ := startFixture(t, func(c *Config) { c.AllowedClients = []netip.Prefix{netip.MustParsePrefix("127.0.0.2/32")} })
	code, _, _ := request(t, "GET", s.Address()+"/description.xml", "", map[string]string{"Authorization": "Bearer management-token"})
	if code != 403 {
		t.Fatalf("management auth bypassed ACL %d", code)
	}
	s2, _ := startFixture(t, nil)
	r, _ := http.NewRequest("GET", s2.Address()+"/description.xml", nil)
	r.Host = "attacker.invalid"
	resp, e := http.DefaultClient.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatal(resp.StatusCode)
	}
}
func TestSOAPRejectsExtraRootAndDuplicateArgument(t *testing.T) {
	s, _ := startFixture(t, nil)
	body := `<s:Envelope xmlns:s="` + soapNS + `"><s:Body><u:GetSystemUpdateID xmlns:u="` + contentDirectory + `"/></s:Body></s:Envelope><s:Envelope xmlns:s="` + soapNS + `"/>`
	code, _, b := request(t, "POST", s.Address()+"/upnp/control/content", body, map[string]string{"SOAPAction": `"` + contentDirectory + `#GetSystemUpdateID"`})
	if code != 500 || !strings.Contains(b, "<errorCode>402</errorCode>") {
		t.Fatalf("extra document %d %s", code, b)
	}
	code, b = soap(t, s, "connection", "GetCurrentConnectionInfo", `<ConnectionID>0</ConnectionID><ConnectionID>0</ConnectionID>`)
	if code != 500 || !strings.Contains(b, "402") {
		t.Fatalf("duplicate %d %s", code, b)
	}
}
