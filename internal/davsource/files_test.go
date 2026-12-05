package davsource

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFilesFetchAcceptsCorrectFramingWithoutDigest(t *testing.T) {
	for _, tc := range []struct {
		mode string
		ok   bool
	}{{"fixed", true}, {"chunked", true}, {"truncated", false}, {"close-delimited", false}} {
		t.Run(tc.mode, func(t *testing.T) {
			const body = "known UTF-8 内容"
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch tc.mode {
				case "fixed":
					w.Header().Set("Content-Length", fmt.Sprint(len(body)))
				case "truncated":
					w.Header().Set("Content-Length", fmt.Sprint(len(body)+2))
				case "chunked":
					w.(http.Flusher).Flush()
				case "close-delimited":
					c, b, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					defer c.Close()
					b.WriteString("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + body)
					b.Flush()
					return
				}
				w.Write([]byte(body))
			}))
			defer s.Close()
			got, err := ReadFilesChild(t.Context(), s.URL+"/archive/", "data.txt", s.Certificate())
			if tc.ok {
				if err != nil || !bytes.Equal(got, []byte(body)) {
					t.Fatalf("did not read framed payload: %q %v", got, err)
				}
			} else if err == nil || got != nil {
				t.Fatalf("published incomplete payload: %q %v", got, err)
			}
		})
	}
}
