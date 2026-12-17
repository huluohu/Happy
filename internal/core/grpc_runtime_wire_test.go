package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"io"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestGRPCRuntimeAdmissionAndSettings(t *testing.T) {
	t.Run("front-settings", func(t *testing.T) {
		rt := grpcTestRuntime(t, grpcTestSpec(t, "127.0.0.1:11001", ""))
		p := grpcWireOpen(t, rt.address(), 65536)
		var settings map[http2.SettingID]uint32
		var increment uint32
		for settings == nil || increment == 0 {
			ev := p.next(t)
			if ev.kind == "settings" {
				settings = ev.settings
			}
			if ev.kind == "window" && ev.id == 0 {
				increment += ev.window
			}
		}
		for id, want := range map[http2.SettingID]uint32{http2.SettingMaxConcurrentStreams: 16, http2.SettingMaxFrameSize: 16384, http2.SettingInitialWindowSize: 65536, http2.SettingMaxHeaderListSize: 8192, http2.SettingHeaderTableSize: 4096} {
			if settings[id] != want {
				t.Errorf("setting %v=%d want=%d", id, settings[id], want)
			}
		}
		if increment+65535 != 1048576 {
			t.Fatal("connection window", increment+65535)
		}
		t.Logf("front raw=%v effective connection=%d", settings, increment+65535)
	})
	t.Run("socket-budget", func(t *testing.T) {
		rt := grpcTestRuntime(t, grpcTestSpec(t, "127.0.0.1:11001", ""))
		var cs []net.Conn
		defer func() {
			for _, c := range cs {
				c.Close()
			}
		}()
		for i := 0; i < 8; i++ {
			c, e := net.Dial("tcp", rt.address())
			if e != nil {
				t.Fatal(e)
			}
			cs = append(cs, c)
		}
		grpcWait(t, func() bool { rt.mu.Lock(); defer rt.mu.Unlock(); return len(rt.fronts) == 8 })
		c, e := net.Dial("tcp", rt.address())
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(time.Second))
		var b [1]byte
		_, e = c.Read(b[:])
		if e != io.EOF {
			t.Fatal("ninth not closed", e)
		}
		if len(rt.global) != 8 {
			t.Fatal("front tokens", len(rt.global))
		}
		cs[0].Close()
		rt.closeAndWait()
		if len(rt.global) != 0 {
			t.Fatal("token leak")
		}
	})
	t.Run("local-global-rollback", func(t *testing.T) {
		entered := make(chan struct{}, 8)
		release := make(chan struct{})
		var calls atomic.Int32
		target, root := grpcTestUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			entered <- struct{}{}
			<-release
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("Grpc-Status", "0")
		}))
		s := grpcTestSpec(t, target, root)
		s.GRPC.MaxConcurrentRPCs = 1
		rt := grpcTestRuntime(t, s)
		cc := grpcTestConn(t, rt.address())
		ch := grpcTestAsyncRequest(t, cc, rt.address(), "/S/M", nil)
		<-entered
		resp := grpcTestRequest(t, cc, rt.address(), "/S/M", nil)
		io.ReadAll(resp.Body)
		resp.Body.Close()
		if grpcRuntimeStatus(resp) != "8" || calls.Load() != 1 {
			t.Fatal("local budget failed")
		}
		close(release)
		r := grpcTestAwaitResponse(t, ch)
		io.ReadAll(r.Body)
		r.Body.Close()
		grpcWait(t, func() bool { return len(rt.global) == 1 })
		for len(rt.global) < cap(rt.global) {
			rt.global <- struct{}{}
		}
		resp = grpcTestRequest(t, cc, rt.address(), "/S/M", nil)
		io.ReadAll(resp.Body)
		resp.Body.Close()
		if grpcRuntimeStatus(resp) != "8" || calls.Load() != 1 {
			t.Fatal("global budget failed")
		}
		for len(rt.global) > 1 {
			<-rt.global
		}
		resp = grpcTestRequest(t, cc, rt.address(), "/S/M", nil)
		io.ReadAll(resp.Body)
		resp.Body.Close()
		if grpcRuntimeStatus(resp) != "0" || calls.Load() != 2 {
			t.Fatal("failed admission leaked local slot")
		}
	})
}
func TestGRPCRuntimeTLSAndNoReplay(t *testing.T) {
	for _, mode := range []string{"root", "name", "expired", "noALPN", "h1"} {
		t.Run("tls/"+mode, func(t *testing.T) {
			cert, root := grpcTestCert(t, mode == "expired")
			protos := []string{"h2"}
			if mode == "noALPN" {
				protos = nil
			}
			if mode == "h1" {
				protos = []string{"http/1.1"}
			}
			l, e := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: protos})
			if e != nil {
				t.Fatal(e)
			}
			var calls atomic.Int32
			p := new(http.Protocols)
			p.SetHTTP2(true)
			p.SetHTTP1(true)
			server := &http.Server{Protocols: p, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) })}
			done := make(chan struct{})
			go func() { defer close(done); server.Serve(l) }()
			defer func() { server.Close(); <-done }()
			s := grpcTestSpec(t, l.Addr().String(), root)
			if mode == "root" {
				_, s.GRPC.RootPEM = grpcTestCert(t, false)
			}
			if mode == "name" {
				s.GRPC.ServerName = "wrong.local"
			}
			rt := grpcTestRuntime(t, s)
			cc := grpcTestConn(t, rt.address())
			resp := grpcTestRequest(t, cc, rt.address(), "/S/M", nil)
			b, e := io.ReadAll(resp.Body)
			resp.Body.Close()
			if e != nil || grpcRuntimeStatus(resp) != "14" || len(b) != 0 || calls.Load() != 0 {
				t.Fatalf("TLS rejection status=%s e=%v app=%d", grpcRuntimeStatus(resp), e, calls.Load())
			}
		})
	}
	for _, mode := range []string{"goaway", "refused", "reset"} {
		for _, after := range []bool{false, true} {
			t.Run(mode+"/after"+strconv.FormatBool(after), func(t *testing.T) {
				target, root, done := grpcRawPeer(t, func(c net.Conn, f *http2.Framer) *grpcRawResult {
					r := &grpcRawResult{settings: make(map[http2.SettingID]uint32)}
					f.WriteSettings()
					sent := false
					pending := []byte{}
					for {
						fr, e := f.ReadFrame()
						if e != nil {
							r.err = e
							return r
						}
						trigger := false
						id := uint32(1)
						switch fr := fr.(type) {
						case *http2.SettingsFrame:
							if !fr.IsAck() {
								fr.ForeachSetting(func(s http2.Setting) error { r.settings[s.ID] = s.Val; return nil })
								f.WriteSettingsAck()
							}
						case *http2.WindowUpdateFrame:
							if fr.StreamID == 0 {
								r.increment += fr.Increment
							}
						case *http2.HeadersFrame:
							r.headers++
							id = fr.StreamID
							trigger = !after
						case *http2.DataFrame:
							id = fr.StreamID
							pending = append(pending, fr.Data()...)
							if len(pending) >= 5 && len(pending) >= 5+int(binary.BigEndian.Uint32(pending[1:5])) {
								r.messages++
								trigger = after
								pending = nil
							}
						}
						if trigger && !sent {
							sent = true
							switch mode {
							case "goaway":
								f.WriteGoAway(0, http2.ErrCodeNo, nil)
							case "refused":
								f.WriteRSTStream(id, http2.ErrCodeRefusedStream)
							case "reset":
								f.WriteRSTStream(id, http2.ErrCodeCancel)
							}
						}
					}
				})
				rt := grpcTestRuntime(t, grpcTestSpec(t, target, root))
				dials := grpcCountDials(rt)
				cc := grpcTestConn(t, rt.address())
				resp := grpcTestRequest(t, cc, rt.address(), "/S/M", bytes.NewReader(grpcRuntimeFrame("hello")))
				_, e := io.ReadAll(resp.Body)
				resp.Body.Close()
				if e != nil {
					t.Fatal(e)
				}
				if grpcRuntimeStatus(resp) != "14" {
					t.Fatal("status", grpcRuntimeStatus(resp))
				}
				r := grpcDrainResult(t, done)
				if dials.Load() != 1 {
					t.Fatal("replayed dial", dials.Load())
				}
				if r.headers != 1 {
					t.Fatal("replayed", r.headers)
				}
				if after && r.messages != 1 {
					t.Fatal("fault before message")
				}
				effective := r.settings[http2.SettingHeaderTableSize]
				if effective == 0 {
					effective = 4096
				}
				if r.settings[http2.SettingInitialWindowSize] != 65536 || r.settings[http2.SettingMaxFrameSize] != 16384 || r.settings[http2.SettingMaxHeaderListSize] != 8192 || effective != 4096 || r.increment+65535 != 1048576 {
					t.Fatalf("upstream wire settings=%v effective table=%d window=%d", r.settings, effective, r.increment+65535)
				}
				t.Logf("upstream raw=%v effective table=%d window=%d", r.settings, effective, r.increment+65535)
			})
		}
	}
}
func TestGRPCRuntimeAbortAndJoin(t *testing.T) {
	siblingEntered := make(chan struct{}, 2)
	target, root := grpcTestUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		if r.URL.Path == "/S/Block" {
			w.Write(grpcRuntimeFrame(string(bytes.Repeat([]byte("x"), 128<<10))))
			http.NewResponseController(w).Flush()
		} else {
			siblingEntered <- struct{}{}
			b, e := io.ReadAll(r.Body)
			if e != nil {
				return
			}
			w.Write(b)
		}
		w.Header().Set("Grpc-Status", "0")
	}))
	rt := grpcTestRuntime(t, grpcTestSpec(t, target, root))
	p := grpcWireOpen(t, rt.address(), 1024)
	p.headers(t, 1, "/S/Block", true, hpack.HeaderField{Name: "grpc-timeout", Value: "300m"})
	p.headers(t, 3, "/S/Echo", false)
	<-siblingEntered
	received := 0
	reset := false
	for !reset {
		ev := p.next(t)
		if ev.kind == "data" && ev.id == 1 {
			received += len(ev.data)
		}
		if ev.kind == "reset" && ev.id == 1 {
			reset = true
		}
	}
	if received != 1024 {
		t.Fatalf("blocked stream bytes %d", received)
	}
	p.data(t, 3, grpcRuntimeFrame("sibling"), true)
	var got []byte
	for {
		ev := p.next(t)
		if ev.id == 3 {
			if ev.kind == "reset" {
				t.Fatal("collateral reset")
			}
			got = append(got, ev.data...)
			if ev.end {
				if ev.headers.Get("Grpc-Status") != "0" {
					t.Fatal(ev.headers)
				}
				break
			}
		}
	}
	if !bytes.Equal(got, grpcRuntimeFrame("sibling")) {
		t.Fatal("sibling body", got)
	}
	p.headers(t, 5, "/S/Echo", false)
	<-siblingEntered
	p.data(t, 5, grpcRuntimeFrame("new"), true)
	for {
		ev := p.next(t)
		if ev.id == 5 && ev.end {
			if ev.headers.Get("Grpc-Status") != "0" {
				t.Fatal(ev.headers)
			}
			break
		}
	}
	grpcWait(t, func() bool { rt.mu.Lock(); defer rt.mu.Unlock(); return len(rt.calls) == 0 })
	rt.closeAndWait()
	if len(rt.global) != 0 {
		t.Fatal("owned resources not released")
	}
}

func grpcFaultCounter(f *http2.Framer, mode string, after bool) *grpcRawResult {
	r := &grpcRawResult{settings: make(map[http2.SettingID]uint32)}
	f.WriteSettings()
	sent := false
	pending := []byte{}
	for {
		fr, e := f.ReadFrame()
		if e != nil {
			r.err = e
			return r
		}
		trigger := false
		id := uint32(1)
		switch fr := fr.(type) {
		case *http2.SettingsFrame:
			if !fr.IsAck() {
				f.WriteSettingsAck()
			}
		case *http2.HeadersFrame:
			r.headers++
			id = fr.StreamID
			trigger = !after
			if sent {
				f.WriteRSTStream(id, http2.ErrCodeRefusedStream)
			}
		case *http2.DataFrame:
			id = fr.StreamID
			pending = append(pending, fr.Data()...)
			if len(pending) >= 5 && len(pending) >= 5+int(binary.BigEndian.Uint32(pending[1:5])) {
				r.messages++
				trigger = after
				pending = nil
			}
		}
		if trigger && !sent {
			sent = true
			if mode == "death" {
				return r
			}
			f.WriteRSTStream(id, http2.ErrCodeRefusedStream)
		}
	}
}
func TestGRPCRuntimeNoReplayDrainControl(t *testing.T) {
	for _, control := range []bool{false, true} {
		t.Run(strconv.FormatBool(control), func(t *testing.T) {
			target, root, done := grpcRawPeer(t, func(c net.Conn, f *http2.Framer) *grpcRawResult { return grpcFaultCounter(f, "refused", false) })
			s := grpcTestSpec(t, target, root)
			rt := grpcTestRuntime(t, s)
			dials := grpcCountDials(rt)
			if !control {
				cc := grpcTestConn(t, rt.address())
				resp := grpcTestRequest(t, cc, rt.address(), "/S/M", bytes.NewReader(grpcRuntimeFrame("x")))
				io.ReadAll(resp.Body)
				resp.Body.Close()
				if grpcRuntimeStatus(resp) != "14" {
					t.Fatal(grpcRuntimeStatus(resp))
				}
			} else {
				// Same production transport, but deliberately call the same bound connection
				// twice. The very same draining counter must detect the second HEADERS.
				cc, e := rt.transport.NewClientConn(grpcCtx(t), "https", target)
				if e != nil {
					t.Fatal(e)
				}
				for i := 0; i < 2; i++ {
					r, _ := http.NewRequestWithContext(grpcCtx(t), "POST", "https://fixture.local/S/M", bytes.NewReader(grpcRuntimeFrame("x")))
					r.Header.Set("Content-Type", "application/grpc")
					if _, e = cc.RoundTrip(r); e == nil {
						t.Error("faulted explicit call succeeded")
					}
				}
				cc.Close()
			}
			got := grpcDrainResult(t, done)
			if dials.Load() != 1 {
				t.Fatal("replayed dial", dials.Load())
			}
			want := 1
			if control {
				want = 2
			}
			if got.headers != want {
				t.Fatalf("counter=%d want=%d", got.headers, want)
			}
			if control {
				t.Log("negative control: single-invocation predicate rejected HEADERS=2")
			}
		})
	}
	for _, after := range []bool{false, true} {
		t.Run("connection-death-after"+strconv.FormatBool(after), func(t *testing.T) {
			target, root, done := grpcRawPeer(t, func(c net.Conn, f *http2.Framer) *grpcRawResult { return grpcFaultCounter(f, "death", after) })
			rt := grpcTestRuntime(t, grpcTestSpec(t, target, root))
			dials := grpcCountDials(rt)
			cc := grpcTestConn(t, rt.address())
			resp := grpcTestRequest(t, cc, rt.address(), "/S/M", bytes.NewReader(grpcRuntimeFrame("x")))
			io.ReadAll(resp.Body)
			resp.Body.Close()
			if grpcRuntimeStatus(resp) != "14" {
				t.Fatal(grpcRuntimeStatus(resp))
			}
			r := <-done
			if dials.Load() != 1 {
				t.Fatal("replayed death dial", dials.Load())
			}
			if r.headers != 1 {
				t.Fatal("replayed death", r.headers)
			}
			if after && r.messages != 1 {
				t.Fatal("death before message")
			}
		})
	}
}

// Revised SDK boundary: undeclared trailers silently removed by net/http
// cannot be detected as 13. This raw upstream observes the actual wire, unlike
// another Go Handler that would share the same visibility limitation.
func TestGRPCRuntimeUndeclaredTrailers(t *testing.T) {
	target, root, done := grpcRawPeer(t, func(c net.Conn, f *http2.Framer) *grpcRawResult {
		result := &grpcRawResult{}
		f.WriteSettings()
		dec := hpack.NewDecoder(4096, nil)
		var body []byte
		ended := false
		for {
			frame, err := f.ReadFrame()
			if err != nil {
				result.err = err
				return result
			}
			last := false
			switch fr := frame.(type) {
			case *http2.SettingsFrame:
				if !fr.IsAck() {
					f.WriteSettingsAck()
				}
			case *http2.HeadersFrame:
				result.headers++
				if !fr.HeadersEnded() {
					t.Error("unexpected fragmented fixture header")
				}
				fields, err := dec.DecodeFull(fr.HeaderBlockFragment())
				if err != nil {
					t.Error(err)
				}
				for _, field := range fields {
					switch field.Name {
					case "x-late", "cookie", "x-happy-synthetic", "forwarded":
						t.Errorf("undeclared trailer leaked on upstream wire: %s", field.Name)
					}
				}
				last = fr.StreamEnded()
			case *http2.DataFrame:
				body = append(body, fr.Data()...)
				last = fr.StreamEnded()
			}
			if last && !ended {
				ended = true
				if result.headers != 1 {
					t.Errorf("upstream trailing HEADERS forwarded: count=%d", result.headers)
				}
				if !bytes.Equal(body, grpcRuntimeFrame("x")) {
					t.Error("request body changed")
				}
				f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: grpcHPACK([]hpack.HeaderField{{Name: ":status", Value: "200"}, {Name: "content-type", Value: "application/grpc"}, {Name: "grpc-status", Value: "0"}}), EndHeaders: true, EndStream: true})
			}
		}
	})
	rt := grpcTestRuntime(t, grpcTestSpec(t, target, root))
	p := grpcWireOpen(t, rt.address(), 65536)
	p.headers(t, 1, "/S/M", false)
	p.data(t, 1, grpcRuntimeFrame("x"), false)
	p.mu.Lock()
	err := p.f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: grpcHPACK([]hpack.HeaderField{{Name: "x-late", Value: "synthetic"}, {Name: "cookie", Value: "synthetic"}, {Name: "x-happy-synthetic", Value: "synthetic"}, {Name: "forwarded", Value: "synthetic"}}), EndHeaders: true, EndStream: true})
	p.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	for {
		ev := p.next(t)
		if ev.id == 1 && ev.end {
			if ev.headers.Get("Grpc-Status") != "0" {
				t.Fatal(ev.headers)
			}
			break
		}
	}
	result := grpcDrainResult(t, done)
	if result.headers != 1 {
		t.Fatal("trailing HEADERS on upstream", result.headers)
	}
	t.Log("design revision: SDK-invisible undeclared trailers not detected; raw upstream proves no tail fields or trailing HEADERS forwarded")
}

func TestGRPCRuntimeResourceLimits(t *testing.T) {
	for _, direction := range []string{"request", "response"} {
		for _, mode := range []string{"length", "messages", "total", "flag", "truncated"} {
			t.Run(direction+"/"+mode, func(t *testing.T) {
				var bad []byte
				want := "8"
				switch mode {
				case "length":
					bad = []byte{0, 0, 64, 0, 1}
				case "messages":
					bad = bytes.Repeat(grpcRuntimeFrame(""), 1025)
				case "total":
					frame := grpcRuntimeFrame(string(bytes.Repeat([]byte("x"), 4<<20)))
					bad = bytes.Repeat(frame, 4)
				case "flag":
					bad = []byte{1, 0, 0, 0, 0}
					want = "13"
				case "truncated":
					bad = []byte{0, 0, 0, 0, 1}
					want = "13"
				}
				target, root := grpcTestUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/grpc")
					w.Header().Set("Trailer", "Grpc-Status")
					if direction == "response" {
						w.Write(bad)
						w.Header().Set("Grpc-Status", "0")
					} else {
						io.Copy(io.Discard, r.Body)
						<-r.Context().Done()
					}
				}))
				rt := grpcTestRuntime(t, grpcTestSpec(t, target, root))
				cc := grpcTestConn(t, rt.address())
				var body io.Reader
				if direction == "request" {
					body = bytes.NewReader(bad)
				}
				resp := grpcTestRequest(t, cc, rt.address(), "/S/M", body)
				_, e := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if direction == "response" && mode == "truncated" {
					if e == nil {
						t.Fatal("partial response not reset")
					}
					return
				}
				if e != nil {
					t.Fatal(e)
				}
				if grpcRuntimeStatus(resp) != want {
					t.Fatalf("got=%s want=%s", grpcRuntimeStatus(resp), want)
				}
			})
		}
	}
}

// Stack barriers prove the production pump is actually blocked at the claimed
// operation. They are test-only and do not add runtime hooks or sleeps.
func grpcPumpBlocked(operation string) bool {
	b := make([]byte, 1<<20)
	n := runtime.Stack(b, true)
	for _, stack := range strings.Split(string(b[:n]), "\n\n") {
		if strings.Contains(stack, "(*grpcCall).upload") && strings.Contains(stack, operation) {
			return true
		}
	}
	return false
}
func TestGRPCRuntimeEarlyRawFlow(t *testing.T) {
	for _, flow := range []bool{false, true} {
		for _, trailer := range []bool{false, true} {
			for _, status := range []string{"0", "7"} {
				t.Run(fmt.Sprintf("flow%v/trailer%v/status%s", flow, trailer, status), func(t *testing.T) {
					ready := make(chan struct{})
					release := make(chan struct{})
					defer func() {
						select {
						case <-release:
						default:
							close(release)
						}
					}()
					target, root, done := grpcRawPeer(t, func(c net.Conn, f *http2.Framer) *grpcRawResult {
						r := &grpcRawResult{}
						window := uint32(65536)
						if flow {
							window = 0
						}
						f.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: window})
						sent := false
						for {
							fr, e := f.ReadFrame()
							if e != nil {
								r.err = e
								return r
							}
							switch fr := fr.(type) {
							case *http2.SettingsFrame:
								if !fr.IsAck() {
									f.WriteSettingsAck()
								}
							case *http2.HeadersFrame:
								r.headers++
								if !sent {
									sent = true
									close(ready)
									<-release
									hs := []hpack.HeaderField{{Name: ":status", Value: "200"}, {Name: "content-type", Value: "application/grpc"}}
									if !trailer {
										hs = append(hs, hpack.HeaderField{Name: "grpc-status", Value: status})
									}
									f.WriteHeaders(http2.HeadersFrameParam{StreamID: fr.StreamID, BlockFragment: grpcHPACK(hs), EndHeaders: true, EndStream: !trailer})
									if trailer {
										f.WriteData(fr.StreamID, false, grpcRuntimeFrame("early"))
										f.WriteHeaders(http2.HeadersFrameParam{StreamID: fr.StreamID, BlockFragment: grpcHPACK([]hpack.HeaderField{{Name: "grpc-status", Value: status}}), EndHeaders: true, EndStream: true})
									}
								}
							}
						}
					})
					rt := grpcTestRuntime(t, grpcTestSpec(t, target, root))
					cc := grpcTestConn(t, rt.address())
					pr, pw := io.Pipe()
					defer pr.Close()
					defer pw.Close()
					var input io.Reader = pr
					if flow {
						input = bytes.NewReader(grpcRuntimeFrame(string(bytes.Repeat([]byte("x"), 4<<20))))
					}
					req, _ := http.NewRequestWithContext(grpcCtx(t), "POST", "http://"+rt.address()+"/S/M", input)
					req.Header.Set("Content-Type", "application/grpc")
					req.Header.Set("Te", "trailers")
					type outcome struct {
						resp *http.Response
						err  error
					}
					response := make(chan outcome, 1)
					go func() { resp, err := cc.RoundTrip(req); response <- outcome{resp, err} }()

					grpcAwait(t, ready)
					operation := "internal/http2.(*pipe).Read"
					if flow {
						operation = "io.(*pipe).write"
					}
					grpcWait(t, func() bool { return grpcPumpBlocked(operation) })
					close(release)
					got := <-response
					if got.err != nil {
						t.Fatal(got.err)
					}
					body, err := io.ReadAll(got.resp.Body)
					got.resp.Body.Close()
					if err != nil {
						t.Fatal("normal early final reset frontend", err)
					}
					if grpcRuntimeStatus(got.resp) != status {
						t.Fatal("status", grpcRuntimeStatus(got.resp))
					}

					if trailer && !bytes.Equal(body, grpcRuntimeFrame("early")) {
						t.Fatal("early data lost")
					}
					if !trailer && len(body) != 0 {
						t.Fatal("unexpected body")
					}
					r := grpcDrainResult(t, done)
					if r.headers != 1 {
						t.Fatal("early replay")
					}
					grpcWait(t, func() bool { rt.mu.Lock(); defer rt.mu.Unlock(); return len(rt.calls) == 0 })
				})
			}
		}
	}
}

type grpcLifecycleWriter struct {
	http.ResponseWriter
	entered, release chan struct{}
	returned         atomic.Bool
	late             atomic.Int32
	writes           atomic.Int32
}

func (w *grpcLifecycleWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *grpcLifecycleWriter) SetReadDeadline(d time.Time) error {
	if w.returned.Load() {
		w.late.Add(1)
	}
	if !d.IsZero() {
		close(w.entered)
		<-w.release
	}
	return http.NewResponseController(w.ResponseWriter).SetReadDeadline(d)
}
func (w *grpcLifecycleWriter) SetWriteDeadline(d time.Time) error {
	if w.returned.Load() {
		w.late.Add(1)
	}
	if !d.IsZero() {
		w.writes.Add(1)
	}
	return http.NewResponseController(w.ResponseWriter).SetWriteDeadline(d)
}
func TestGRPCRuntimeAbortDuringNormalCleanup(t *testing.T) {
	for _, mode := range []string{"deadline", "reset"} {
		t.Run(mode, func(t *testing.T) {
			target, root := grpcTestUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/grpc")
				w.Header().Set("Grpc-Status", "0")
			}))
			rt, e := newGRPCRuntime(grpcTestSpec(t, target, root), make(chan struct{}, 128))
			if e != nil {
				t.Fatal(e)
			}
			defer rt.closeAndWait()
			entered, release := make(chan struct{}), make(chan struct{})
			observed := make(chan *grpcLifecycleWriter, 1)
			original := rt.server.Handler
			rt.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/S/Block" {
					lw := &grpcLifecycleWriter{ResponseWriter: w, entered: entered, release: release}
					defer func() { lw.returned.Store(true); observed <- lw }()
					original.ServeHTTP(lw, r)
				} else {
					original.ServeHTTP(w, r)
				}
			})
			rt.start()
			p := grpcWireOpen(t, rt.address(), 65536)
			extras := []hpack.HeaderField{}
			if mode == "deadline" {
				extras = append(extras, hpack.HeaderField{Name: "grpc-timeout", Value: "200m"})
			}
			p.headers(t, 1, "/S/Block", false, extras...)
			grpcAwait(t, entered)
			if mode == "reset" {
				p.mu.Lock()
				e = p.f.WriteRSTStream(1, http2.ErrCodeCancel)
				p.mu.Unlock()
				if e != nil {
					t.Fatal(e)
				}
			} else {
				for {
					ev := p.next(t)
					if ev.id == 1 && ev.kind == "reset" {
						break
					}
					if ev.id == 1 && ev.end && ev.headers.Get("Grpc-Status") == "0" {
						t.Fatal("cleanup swallowed deadline")
					}
				}
			}
			if mode == "reset" {
				grpcWait(t, func() bool {
					rt.mu.Lock()
					defer rt.mu.Unlock()
					for c := range rt.calls {
						c.mu.Lock()
						aborted := c.aborted
						c.mu.Unlock()
						if aborted {
							return true
						}
					}
					return false
				})
			}

			close(release)
			var lw *grpcLifecycleWriter
			select {
			case lw = <-observed:
			case <-time.After(grpcTestBound):
				t.Fatal("callback/handler not joined")
			}
			if lw.late.Load() != 0 || lw.writes.Load() == 0 {
				t.Fatalf("late=%d aborts=%d", lw.late.Load(), lw.writes.Load())
			}
			p.headers(t, 3, "/S/Next", true)
			for {
				ev := p.next(t)
				if ev.id == 3 && ev.end {
					if ev.headers.Get("Grpc-Status") != "0" {
						t.Fatal(ev.headers)
					}
					break
				}
			}
		})
	}
}

func TestGRPCRuntimeUpstreamHeaderBudget(t *testing.T) {
	for _, long := range []bool{false, true} {
		t.Run(strconv.FormatBool(long), func(t *testing.T) {
			var calls atomic.Int32
			target, root := grpcTestUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", "application/grpc")
				w.Header().Set("Grpc-Status", "0")
			}))
			s := grpcTestSpec(t, target, root)
			if long {
				s.GRPC.ServerName = strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
			}
			rt := grpcTestRuntime(t, s)
			cc := grpcTestConn(t, rt.address())
			req, _ := http.NewRequestWithContext(grpcCtx(t), "POST", "http://"+rt.address()+"/S/M", io.NopCloser(strings.NewReader("")))
			req.ContentLength = -1
			req.Header.Set("Content-Type", "application/grpc")
			req.Header.Set("Te", "trailers")
			req.Header.Set("User-Agent", "fixture")
			req.Header.Set("X-Pad", "")
			pseudo := len(":method") + 4 + 32 + len(":scheme") + 4 + 32 + len(":authority") + len(rt.address()) + 32 + len(":path") + len("/S/M") + 32
			n := pseudo
			headers := req.Header.Clone()
			headers.Set("Grpc-Accept-Encoding", "identity")
			for k, vs := range headers {
				for _, v := range vs {
					n += len(k) + len(v) + 32
				}
			}
			req.Header.Set("X-Pad", strings.Repeat("x", 8100-n))
			resp, e := cc.RoundTrip(req)
			if e != nil {
				t.Fatal(e)
			}
			io.ReadAll(resp.Body)
			resp.Body.Close()
			want := "0"
			count := int32(1)
			if long {
				want = "8"
				count = 0
			}
			if grpcRuntimeStatus(resp) != want || calls.Load() != count {
				t.Fatalf("actual upstream authority budget status=%s calls=%d want=%s/%d", grpcRuntimeStatus(resp), calls.Load(), want, count)
			}
		})
	}
}

func TestGRPCRuntimeHTTP1Rejected(t *testing.T) {
	var calls atomic.Int32
	target, root := grpcTestUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	rt := grpcTestRuntime(t, grpcTestSpec(t, target, root))
	for _, extra := range []string{"", "Connection: Upgrade\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n"} {
		c, e := net.Dial("tcp", rt.address())
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(time.Second))
		fmt.Fprintf(c, "POST /S/M HTTP/1.1\r\nHost: %s\r\nContent-Type: application/grpc\r\nContent-Length: 0\r\n%s\r\n", rt.address(), extra)
		_, e = io.ReadAll(c)
		c.Close()
		if ne, ok := e.(net.Error); ok && ne.Timeout() {
			t.Fatal("HTTP1 probe not rejected promptly")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("HTTP1 application invocation")
	}
}
func grpcCountDials(rt *grpcRuntime) *atomic.Int32 {
	n := new(atomic.Int32)
	rt.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		n.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	return n
}
func TestGRPCRuntimeCloseBlockedDirections(t *testing.T) {
	for _, mode := range []string{"request-read", "pipe-write", "frontend-write"} {
		t.Run(mode, func(t *testing.T) {
			var target, root string
			var peerDone <-chan *grpcRawResult
			var peerReady <-chan struct{}
			if mode == "pipe-write" {
				target, root, peerDone, peerReady = grpcZeroWindowClosePeer(t)
			} else {
				target, root = grpcTestUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/grpc")
					w.Header().Set("Trailer", "Grpc-Status")
					if mode == "frontend-write" {
						w.Write(grpcRuntimeFrame(string(bytes.Repeat([]byte("x"), 128<<10))))
						http.NewResponseController(w).Flush()
						w.Header().Set("Grpc-Status", "0")
					} else {
						w.WriteHeader(200)
						http.NewResponseController(w).Flush()
						io.Copy(io.Discard, r.Body)
					}
				}))
			}
			rt := grpcTestRuntime(t, grpcTestSpec(t, target, root))
			var returned chan struct{}
			var sourceDone chan struct{}
			if mode == "pipe-write" {
				cc := grpcTestConn(t, rt.address())
				source, writeSource := io.Pipe()
				t.Cleanup(func() { source.Close(); writeSource.Close() })
				r, _ := http.NewRequestWithContext(grpcCtx(t), "POST", "http://"+rt.address()+"/S/M", source)
				r.Header.Set("Content-Type", "application/grpc")
				r.Header.Set("Te", "trailers")
				returned = make(chan struct{})
				go func() {
					defer close(returned)
					resp, e := cc.RoundTrip(r)
					if e == nil {
						io.Copy(io.Discard, resp.Body)
						resp.Body.Close()
					}
				}()
				grpcAwait(t, peerReady)
				sourceDone = make(chan struct{})
				go func() {
					defer close(sourceDone)
					defer writeSource.Close()
					writeSource.Write(grpcRuntimeFrame(string(bytes.Repeat([]byte("x"), 4<<20))))
				}()
				grpcWait(t, func() bool { return grpcPumpBlocked("io.(*pipe).write") })
			} else {
				p := grpcWireOpen(t, rt.address(), 1024)
				p.headers(t, 1, "/S/M", mode == "frontend-write")
				if mode == "request-read" {
					grpcWait(t, func() bool { return grpcPumpBlocked("internal/http2.(*pipe).Read") })
				} else {
					n := 0
					for n < 1024 {
						ev := p.next(t)
						if ev.kind == "data" {
							n += len(ev.data)
						}
					}
					if n != 1024 {
						t.Fatal("not flow blocked", n)
					}
				}
			}
			rt.closeAndWait()
			if returned != nil {
				grpcAwait(t, returned)
			}
			if peerDone != nil {
				grpcServiceClosePeerResult(t, peerDone)
			}
			if sourceDone != nil {
				grpcAwait(t, sourceDone)
			}
			if len(rt.global) != 0 {
				t.Fatal("owned tokens retained")
			}
			rt.mu.Lock()
			calls, fronts := len(rt.calls), len(rt.fronts)
			rt.mu.Unlock()
			if calls != 0 || fronts != 0 {
				t.Fatal("registered resources retained")
			}
		})
	}
}

// These intentionally broken controller adapters are negative controls. They
// run the real runtime and assert the safety predicate fails, not that the test
// suite is red. Neither adapter is reachable from production.
type grpcBrokenDeadlineWriter struct {
	http.ResponseWriter
	mode        string
	closeSocket func()
	aborted     chan struct{}
	once        sync.Once
}

func (w *grpcBrokenDeadlineWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *grpcBrokenDeadlineWriter) SetWriteDeadline(d time.Time) error {
	if d.IsZero() {
		return nil
	}
	w.once.Do(func() {
		if w.mode == "whole-socket" {
			w.closeSocket()
		}
		close(w.aborted)
	})
	return nil
}
func TestGRPCRuntimeAbortNegativeControls(t *testing.T) {
	for _, mode := range []string{"derived-only", "whole-socket"} {
		t.Run(mode, func(t *testing.T) {
			siblingEntered, siblingCanceled := make(chan struct{}), make(chan struct{})
			target, root := grpcTestUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/grpc")
				w.Header().Set("Trailer", "Grpc-Status")
				if r.URL.Path == "/S/Block" {
					w.Write(grpcRuntimeFrame(string(bytes.Repeat([]byte("x"), 128<<10))))
					http.NewResponseController(w).Flush()
				} else {
					close(siblingEntered)
					io.Copy(io.Discard, r.Body)
					close(siblingCanceled)
				}
				w.Header().Set("Grpc-Status", "0")
			}))
			rt, e := newGRPCRuntime(grpcTestSpec(t, target, root), make(chan struct{}, 128))
			if e != nil {
				t.Fatal(e)
			}
			aborted := make(chan struct{})
			socket := make(chan net.Conn, 1)
			original := rt.server.Handler
			rt.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/S/Block" {
					w = &grpcBrokenDeadlineWriter{ResponseWriter: w, mode: mode, closeSocket: func() { (<-socket).Close() }, aborted: aborted}
				}
				original.ServeHTTP(w, r)
			})
			rt.start()
			p := grpcWireOpen(t, rt.address(), 1024)
			socket <- p.c
			defer rt.closeAndWait()
			defer p.c.Close()
			p.headers(t, 1, "/S/Block", true, hpack.HeaderField{Name: "grpc-timeout", Value: "200m"})
			p.headers(t, 3, "/S/Echo", false)
			grpcAwait(t, siblingEntered)
			n := 0
			for n < 1024 {
				ev := p.next(t)
				if ev.id == 1 && ev.kind == "data" {
					n += len(ev.data)
				}
			}
			grpcAwait(t, aborted)
			if mode == "derived-only" {
				// The real deadline/cancel fired, but omitting stream-local write deadline
				// leaves Happy's response writer owned and blocked until the socket closes.
				rt.mu.Lock()
				active := len(rt.calls)
				rt.mu.Unlock()
				if active < 2 {
					t.Fatal("derived-only negative control failed to retain blocked writer")
				}
				select {
				case <-siblingCanceled:
					t.Fatal("derived-only unexpectedly killed sibling")
				default:
				}
				t.Log("negative control caught blocked writer after derived cancellation")
			} else {
				grpcAwait(t, siblingCanceled)
				t.Log("negative control caught whole-socket collateral sibling cancellation")
			}
			p.c.Close()
			rt.closeAndWait()
			if len(rt.global) != 0 {
				t.Fatal("control cleanup leaked")
			}
		})
	}
}

func TestGRPCRuntimeSDKStress(t *testing.T) {
	target, root := grpcTestUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Grpc-Status", "0")
	}))
	baseline := runtime.NumGoroutine()
	for i := 0; i < 30; i++ {
		rt := grpcTestRuntime(t, grpcTestSpec(t, target, root))
		cc := grpcTestConn(t, rt.address())
		resp := grpcTestRequest(t, cc, rt.address(), "/S/M", bytes.NewReader(grpcRuntimeFrame("stress")))
		io.ReadAll(resp.Body)
		resp.Body.Close()
		if grpcRuntimeStatus(resp) != "0" {
			t.Fatal("stress status")
		}
		cc.Close()
		rt.closeAndWait()
		if len(rt.global) != 0 {
			t.Fatal("owned leak")
		}
	}
	runtime.GC()
	grpcWait(t, func() bool { return runtime.NumGoroutine() <= baseline+8 })
	t.Logf("finite SDK stress: before=%d after=%d allowance=8; not a guarantee that ClientConn.Close synchronously joins SDK goroutines", baseline, runtime.NumGoroutine())
}

func TestGRPCRuntimeSixteenCallBoundary(t *testing.T) {
	entered := make(chan struct{}, 16)
	release := make(chan struct{})
	var calls atomic.Int32
	target, root := grpcTestUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		entered <- struct{}{}
		<-release
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Grpc-Status", "0")
	}))
	rt := grpcTestRuntime(t, grpcTestSpec(t, target, root))
	cc := grpcTestConn(t, rt.address())
	pending := make([]<-chan grpcTestOutcome, 16)
	for i := range pending {
		pending[i] = grpcTestAsyncRequest(t, cc, rt.address(), "/S/M", nil)
	}
	for range pending {
		grpcAwait(t, entered)
	}
	other := grpcTestConn(t, rt.address())
	resp := grpcTestRequest(t, other, rt.address(), "/S/M", nil)
	io.ReadAll(resp.Body)
	resp.Body.Close()
	if grpcRuntimeStatus(resp) != "8" || calls.Load() != 16 {
		t.Fatalf("17th call admitted status=%s calls=%d", grpcRuntimeStatus(resp), calls.Load())
	}
	if len(rt.global) != 18 {
		t.Fatal("global front+RPC ownership", len(rt.global))
	}
	close(release)
	for _, ch := range pending {
		resp := grpcTestAwaitResponse(t, ch)
		io.ReadAll(resp.Body)
		resp.Body.Close()
		if grpcRuntimeStatus(resp) != "0" {
			t.Fatal(grpcRuntimeStatus(resp))
		}
	}
	rt.closeAndWait()
	if len(rt.global) != 0 {
		t.Fatal("16-call release leaked")
	}
}

func TestGRPCRuntimeUpstreamRegisterClosedGate(t *testing.T) {
	for _, mode := range []string{"close-before-register", "concurrent"} {
		t.Run(mode, func(t *testing.T) {
			target, root, done := grpcRawPeer(t, func(c net.Conn, f *http2.Framer) *grpcRawResult {
				r := &grpcRawResult{}
				f.WriteSettings()
				for {
					fr, e := f.ReadFrame()
					if e != nil {
						r.err = e
						return r
					}
					if s, ok := fr.(*http2.SettingsFrame); ok && !s.IsAck() {
						f.WriteSettingsAck()
					}
					if _, ok := fr.(*http2.HeadersFrame); ok {
						r.headers++
					}
				}
			})
			rt := grpcTestRuntime(t, grpcTestSpec(t, target, root))
			cc, e := rt.transport.NewClientConn(grpcCtx(t), "https", target)
			if e != nil {
				t.Fatal(e)
			}
			_, cancel := context.WithCancel(context.Background())
			defer cancel()
			call := &grpcCall{upstreamCancel: cancel}
			if mode == "close-before-register" {
				call.stopUpstream()
				call.register(cc)
			} else {
				var wg sync.WaitGroup
				wg.Go(func() { call.register(cc) })
				for i := 0; i < 8; i++ {
					wg.Go(call.stopUpstream)
				}
				wg.Wait()
			}
			if cc.Err() == nil {
				t.Fatal("late upstream connection left open")
			}
			// This is an immediate, forced close: the peer's SETTINGS/ACK may
			// still be unread, so TCP can report reset rather than EOF.
			result := grpcServiceClosePeerResult(t, done)
			if result.headers != 0 {
				t.Fatal("registration sent an application RPC")
			}
		})
	}
}
