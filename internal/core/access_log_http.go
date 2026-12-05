package core

import (
	"bufio"
	"net"
	"net/http"
	"time"
)

// ResponseController traversal and the HTTP/1 hijacker/flusher contracts remain
// available; only final status and elapsed time cross the privacy boundary.
type accessResponse struct {
	http.ResponseWriter
	status int
}

func (w *accessResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *accessResponse) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	if status >= 100 && status < 200 && status != 101 {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}
func (w *accessResponse) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(200)
	}
	return w.ResponseWriter.Write(b)
}
func (w *accessResponse) Flush() { _ = w.FlushError() }
func (w *accessResponse) FlushError() error {
	if w.status == 0 {
		w.WriteHeader(200)
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}
func (w *accessResponse) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, b, e := http.NewResponseController(w.ResponseWriter).Hijack()
	if e == nil && w.status == 0 {
		w.status = 101
	}
	return c, b, e
}
func (s *accessLogStore) wrap(service string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		writer := &accessResponse{ResponseWriter: w}
		finished := false
		defer func() {
			status := writer.status
			if status == 0 {
				status = 500
				if finished {
					status = 200
				}
			}
			s.capture(service, r.Method, status, time.Since(start))
		}()
		next.ServeHTTP(writer, r)
		finished = true
	})
}
