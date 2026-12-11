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

// Provider ETags describe a representation within that granted reader's
// view. They are not evidence that two authorized readers share an identity.
func TestOwnedRootListingVersionKeepsExplicitReaderIdentity(t *testing.T) {
	const name, tag = "audit.txt", `"same-version"`
	const passA, passB = "isolated fixture password A", "isolated fixture password B"
	const bodyA, bodyB = "owned report for A", "owned report for B"
	var retiredA atomic.Bool
	var listsA, listsB, readsA, readsB, refusedA atomic.Int32
	owned := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		var body string
		var listed, read *atomic.Int32
		switch {
		case ok && username == "reader-a" && password == passA:
			if retiredA.Load() {
				refusedA.Add(1)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			body, listed, read = bodyA, &listsA, &readsA
		case ok && username == "reader-b" && password == passB:
			body, listed, read = bodyB, &listsB, &readsB
		default:
			t.Error("unexpected reader on the owned provider")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == "PROPFIND" && r.URL.Path == "/archive/" && r.Header.Get("Depth") == "1":
			listed.Add(1)
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusMultiStatus)
			fmt.Fprint(w, `<d:multistatus xmlns:d="DAV:"><d:response><d:href>/archive/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response><d:response><d:href>/archive/audit.txt</d:href><d:propstat><d:prop><d:resourcetype/><d:getetag>"same-version"</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>`)
		case r.Method == http.MethodGet && r.URL.Path == "/archive/"+name && r.Header.Get("If-Match") == tag:
			read.Add(1)
			w.Header().Set("ETag", tag)
			w.Header().Set("Content-Length", fmt.Sprint(len(body)))
			fmt.Fprint(w, body)
		default:
			t.Errorf("unexpected owned route or validator: method %q path %q", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer owned.Close()
	endpoint := owned.URL + "/archive/"
	ca := owned.Certificate()
	reader := func(user, pass string) *Credentials {
		t.Helper()
		c, err := NewCredentials(endpoint, user, pass, ca)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a, b := reader("reader-a", passA), reader("reader-b", passB)
	if !a.Matches(reader("reader-a", passA)) || a.Matches(b) {
		t.Fatal("opaque credential equality lost the reader distinction")
	}
	list := func(credential *Credentials) Entry {
		t.Helper()
		items, err := ListNativeFolderWithETags(t.Context(), endpoint, nil, ca, credential, false)
		if err != nil || len(items) != 1 || items[0] != (Entry{Name: name, ETag: tag}) {
			t.Fatalf("ordinary authorized root listing: items=%+v error=%v", items, err)
		}
		return items[0]
	}
	read := func(credential *Credentials, item Entry) ([]byte, error) {
		t.Helper()
		return ReadNativeFolderChildIfMatch(t.Context(), endpoint, nil, item.Name, ca, credential, item.ETag, false)
	}

	oldListing := list(a)
	if old, err := read(a, oldListing); err != nil || string(old) != bodyA {
		t.Fatalf("owner A's reviewed read unavailable: bytes=%d error=%v", len(old), err)
	}
	retiredA.Store(true)
	if old, err := read(a, oldListing); err != ErrAccessDenied || len(old) != 0 || readsB.Load() != 0 {
		t.Fatalf("retired reader did not refuse exactly: bytes=%d B reads=%d error=%v", len(old), readsB.Load(), err)
	}
	newListing := list(b)
	if newListing != oldListing {
		t.Fatal("fixture did not preserve the same name and validator across reader identities")
	}
	if next, err := read(b, newListing); err != nil || string(next) != bodyB {
		t.Fatalf("owner B's freshly reviewed read unavailable: bytes=%d error=%v", len(next), err)
	}
	if listsA.Load() != 1 || listsB.Load() != 1 || readsA.Load() != 1 || readsB.Load() != 1 || refusedA.Load() != 1 {
		t.Fatal("reader switch performed an extra request or fallback")
	}
}
