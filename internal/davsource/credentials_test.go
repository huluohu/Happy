package davsource

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDAVCredentialsArePinnedAndNeverRedirected(t *testing.T) {
	var reached, received atomic.Int32
	trap := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		w.WriteHeader(200)
	}))
	defer trap.Close()
	const user, pass = "owned-reader", "synthetic private password"
	owned := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, gotPass, ok := r.BasicAuth()
		if !ok || gotUser != user || gotPass != pass {
			t.Error("pinned source did not receive exact credentials")
		}
		received.Add(1)
		w.Header().Set("Location", trap.URL+"/archive/")
		w.WriteHeader(302)
	}))
	defer owned.Close()
	endpoint := owned.URL + "/archive/"
	c, e := NewCredentials(endpoint, user, pass, owned.Certificate())
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(fmt.Sprintf("%+v %#v", c, *c), pass) {
		t.Fatal("debug print includes private input")
	}
	if _, e := ListLoopbackAuthorized(t.Context(), owned.URL+"/wrong/", owned.Certificate(), c); e != ErrInput ||
		received.Load() != 0 {
		t.Fatal("a different collection could use saved credentials")
	}
	if _, e := ListLoopbackAuthorized(t.Context(), trap.URL+"/archive/", trap.Certificate(), c); e != ErrInput ||
		reached.Load() != 0 {
		t.Fatal("a different authority could use saved credentials")
	}
	if _, e := ListLoopbackAuthorized(t.Context(), endpoint, owned.Certificate(), c); e != ErrUnavailable ||
		received.Load() != 1 || reached.Load() != 0 {
		t.Fatal("redirect was followed or credentials were not received at first origin")
	}
	if _, e := ReadFilesChildAuthorized(t.Context(), endpoint, "audit.txt", owned.Certificate(), c); e != ErrUnavailable ||
		received.Load() != 2 || reached.Load() != 0 {
		t.Fatal("download redirect was followed")
	}
}
