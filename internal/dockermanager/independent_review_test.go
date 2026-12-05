package dockermanager

import (
	"context"
	"testing"
)

func TestIndependentDockerSecurityLabelsCannotDriftBeforePost(t *testing.T) {
	for _, field := range []string{"ProcessLabel", "MountLabel"} {
		t.Run(field, func(t *testing.T) {
			f := newEngineFixture(t)
			m, e := Open(f.config, f.tls)
			if e != nil {
				t.Fatal(e)
			}
			defer m.Close(context.Background())
			before, e := m.Observe(context.Background(), "owned-container")
			if e != nil {
				t.Fatal(e)
			}
			f.mu.Lock()
			f.inspect[field] = "system_u:system_r:spc_t:s0"
			f.mu.Unlock()
			out, e := m.Apply(context.Background(), before, "docker.start", func() error { return nil })
			f.mu.Lock()
			posts := f.posts
			f.mu.Unlock()
			if e == nil || out.Dispatched || posts != 0 {
				t.Fatalf("security-bearing %s drift accepted: err=%v dispatched=%v posts=%d", field, e, out.Dispatched, posts)
			}
		})
	}
}
