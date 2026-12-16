package core

import (
	"net"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func independentFieldSize(h []hpack.HeaderField) int {
	n := 0
	for _, v := range h {
		n += len(v.Name) + len(v.Value) + 32
	}
	return n
}
func independentMapSize(h http.Header) int {
	n := 0
	for k, vs := range h {
		for _, v := range vs {
			n += len(k) + len(v) + 32
		}
	}
	return n
}

// Retains the three independent-review wire probes and adds below-limit
// controls. The original observed 8248/8318/8236 RED is preserved in evidence.
// Each negative now requires bounded status8, not merely transport failure.
func TestGRPCIndependentWireBudgets(t *testing.T) {
	for _, mode := range []string{"request-sdk-default-user-agent", "response-initial-sdk-fields", "response-absent-status-trailer", "response-initial-status-sdk-fields"} {
		for _, overflow := range []bool{true, false} {
			label := "below-limit"
			if overflow {
				label = "overflow"
			}
			t.Run(mode+"/"+label, func(t *testing.T) {
				target, root, done := grpcRawPeer(t, func(c net.Conn, f *http2.Framer) *grpcRawResult {
					result := &grpcRawResult{}
					f.WriteSettings()
					dec := hpack.NewDecoder(4096, nil)
					for {
						frame, err := f.ReadFrame()
						if err != nil {
							result.err = err
							return result
						}
						switch fr := frame.(type) {
						case *http2.SettingsFrame:
							if !fr.IsAck() {
								f.WriteSettingsAck()
							}
						case *http2.HeadersFrame:
							fields, err := dec.DecodeFull(fr.HeaderBlockFragment())
							if err != nil {
								t.Error(err)
							}
							result.headers++
							if n := independentFieldSize(fields); n > 8192 {
								t.Errorf("actual upstream block exceeds 8192: %d", n)
							}
							initial := []hpack.HeaderField{{Name: ":status", Value: "200"}, {Name: "content-type", Value: "application/grpc"}}
							final := []hpack.HeaderField{{Name: "grpc-status", Value: "0"}}
							switch mode {
							case "response-initial-sdk-fields":
								pad := 7900
								if overflow {
									pad = 8050
								}
								initial = append(initial, hpack.HeaderField{Name: "x-pad", Value: strings.Repeat("x", pad)})
							case "response-absent-status-trailer":
								pad := 8090
								if overflow {
									pad = 8155
								}
								final = []hpack.HeaderField{{Name: "x-pad", Value: strings.Repeat("x", pad)}}
							case "response-initial-status-sdk-fields":
								pad := 7900
								if overflow {
									pad = 8000
								}
								initial = append(initial, hpack.HeaderField{Name: "x-pad", Value: strings.Repeat("x", pad)}, hpack.HeaderField{Name: "grpc-status", Value: "7"})
							}
							t.Logf("upstream input initial=%d final=%d", independentFieldSize(initial), independentFieldSize(final))
							if mode == "response-initial-status-sdk-fields" {
								f.WriteHeaders(http2.HeadersFrameParam{StreamID: fr.StreamID, EndHeaders: true, EndStream: true, BlockFragment: grpcHPACK(initial)})
							} else {
								f.WriteHeaders(http2.HeadersFrameParam{StreamID: fr.StreamID, EndHeaders: true, BlockFragment: grpcHPACK(initial)})
								f.WriteHeaders(http2.HeadersFrameParam{StreamID: fr.StreamID, EndHeaders: true, EndStream: true, BlockFragment: grpcHPACK(final)})
							}
						}
					}
				})
				rt := grpcTestRuntime(t, grpcTestSpec(t, target, root))
				p := grpcWireOpen(t, rt.address(), 65536)
				var extra []hpack.HeaderField
				if mode == "request-sdk-default-user-agent" {
					pad := 7680
					if overflow {
						pad = 7748
					}
					extra = append(extra, hpack.HeaderField{Name: "x-pad", Value: strings.Repeat("x", pad)})
				}
				p.headers(t, 1, "/S/M", true, extra...)
				want := "0"
				if mode == "response-absent-status-trailer" {
					want = "2"
				}
				if mode == "response-initial-status-sdk-fields" {
					want = "7"
				}
				if overflow {
					want = "8"
				}
				for {
					ev := p.next(t)
					if ev.id != 1 {
						continue
					}
					if ev.kind == "reset" {
						t.Fatal("sender budget rejection reset instead of bounded status")
					}
					if ev.kind == "data" && len(ev.data) > 0 {
						t.Fatal("unexpected body")
					}
					if ev.kind == "headers" {
						n := independentMapSize(ev.headers)
						t.Logf("actual frontend block=%d final=%v status=%s", n, ev.end, ev.headers.Get("Grpc-Status"))
						if n > 8192 {
							t.Errorf("actual frontend block exceeds 8192: %d", n)
						}
						if overflow && ev.headers.Get("X-Pad") != "" {
							t.Error("oversized metadata escaped before rejection")
						}
						if !overflow && mode == "response-initial-sdk-fields" && !ev.end && len(ev.headers.Get("X-Pad")) != 7900 {
							t.Error("initial positive metadata lost")
						}
						if !overflow && mode == "response-initial-status-sdk-fields" && !ev.end && len(ev.headers.Get("X-Pad")) != 7900 {
							t.Error("initial-status positive metadata lost")
						}
						if ev.end {
							if ev.headers.Get("Grpc-Status") != want {
								t.Errorf("status=%s want=%s", ev.headers.Get("Grpc-Status"), want)
							}
							if !overflow && mode == "response-absent-status-trailer" && len(ev.headers.Get("X-Pad")) != 8090 {
								t.Error("terminal positive metadata lost")
							}
							break
						}
					}
				}
				if overflow && mode == "request-sdk-default-user-agent" {
					// The projected request is rejected after the H2 connection
					// is made but before RoundTrip. Closing with unread SETTINGS
					// can reset TCP; either terminal close must have sent no HEADERS.
					observed := grpcServiceClosePeerResult(t, done)
					if observed.headers != 0 {
						t.Fatalf("upstream application HEADERS=%d want=0", observed.headers)
					}
					return
				}
				if observed := grpcDrainResult(t, done); observed.headers != 1 {
					t.Fatalf("upstream application HEADERS=%d want=1", observed.headers)
				}
			})
		}
	}
}
