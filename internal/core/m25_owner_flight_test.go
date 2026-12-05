package core

import (
	"bytes"
	"os"
	"sync"
	"testing"
	"time"
)

func TestM25FreshOwnerFlightSingleInstallation(t *testing.T) {
	g, p := fileInitializationGateway(t)
	v := g.state.Version
	ack := initialFolderOwnerAcknowledgement{true, true, true}
	base := privateTestBytes(t, g.path)
	one, a, e := g.previewFreshFolderAdmission(p, v, ack)
	if e != nil {
		t.Fatal(e)
	}
	two, b, e := g.previewFreshFolderAdmission(p, v, ack)
	if e != nil {
		t.Fatal(e)
	}
	copyReview, copyDigest, err := g.previewFreshFolderAdmission(p, v, ack)
	if err != nil {
		t.Fatal(err)
	}
	copy := *copyReview
	if _, e = g.admitFreshFolderInMemory(p, &copy, copyDigest); e == nil {
		t.Error("copy of private token admitted")
	}
	other, otherP := fileInitializationGateway(t)
	if _, e = other.admitFreshFolderInMemory(otherP, one, a); e == nil {
		t.Error("another Gateway accepted review")
	}
	start := make(chan struct{})
	type coResult struct {
		a initialFolderOwnerAdmission
		e error
	}
	dones := make(chan coResult, 2)
	var wait sync.WaitGroup
	for i, r := range []*initialFolderOwnerReview{one, two} {
		digest := []string{a, b}[i]
		wait.Add(1)
		go func(r *initialFolderOwnerReview, d string) {
			defer wait.Done()
			<-start
			got, e := g.admitFreshFolderInMemory(p, r, d)
			dones <- coResult{got, e}
		}(r, digest)
	}
	close(start)
	wait.Wait()
	close(dones)
	successes := 0
	for d := range dones {
		if d.e == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Errorf("same installation concurrent successful reviews=%d", successes)
	}
	if len(g.state.Jobs) != 0 || !bytes.Equal(base, privateTestBytes(t, g.path)) {
		t.Fatal("flight wrote durable evidence")
	}
	if _, e = os.Lstat(fileInitRoot(g)); !os.IsNotExist(e) {
		t.Fatal("flight created media")
	}
	when := time.Now().Add(3 * time.Minute)
	g.now = func() time.Time { return when }
	// Only unstarted, in-memory candidates can expire in this slice.
	fresh, d, e := g.previewFreshFolderAdmission(p, v, ack)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.admitFreshFolderInMemory(p, fresh, d); e != nil {
		t.Fatal("unstarted reservation became permanent", e)
	}
}
