package webdavservice

import (
	"fmt"
	"golang.org/x/net/webdav"
	"regexp"
	"testing"
	"time"
)

func TestLockTokensAreUniqueVersionFourUUIDs(t *testing.T) {
	pattern := regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	ls := newLeaseSystem()
	seen := map[string]bool{}
	for i := 0; i < 1024; i++ {
		token, e := ls.Create(time.Now(), webdav.LockDetails{Root: fmt.Sprintf("/file-%d", i), Duration: time.Minute, ZeroDepth: true})
		if e != nil {
			t.Fatal(e)
		}
		if !pattern.MatchString(token) || seen[token] {
			t.Fatalf("invalid or duplicate UUID token %q", token)
		}
		seen[token] = true
		if e = ls.Unlock(time.Now(), token); e != nil {
			t.Fatal(e)
		}
	}
}
