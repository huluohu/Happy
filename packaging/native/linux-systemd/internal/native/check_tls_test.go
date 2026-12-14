package native

import (
	"context"
	"errors"
	"path"
	"reflect"
	"testing"
)

type tlsCheckFixture struct {
	*transitionHost
	t     *testing.T
	mode  string
	calls int
}

func (h *tlsCheckFixture) inspectProductAsService(_ context.Context, r Release, o Owner, args []string, limit int) ([]byte, error) {
	h.calls++
	if !reflect.DeepEqual(args, []string{"--native-management-tls-check-v1"}) || limit != 64 || o != goodOwner() || r.ID != publicGate(h.t, h.transitionHost).ReleaseID || len(h.fs.locks) == 0 {
		h.t.Fatal("wrong TLS inspector custody")
	}
	if h.calls == 2 {
		switch h.mode {
		case "old":
			return nil, errors.New("unknown option")
		case "empty":
			return nil, nil
		case "extra":
			return []byte("happy-native-management-tls-v1:verified\nextra"), nil
		case "boot":
			h.snap.BootID = "changed"
		case "management-ca.pem", "management-tls.json", "state.json.lock":
			name := path.Join(ProductionPaths().Data, h.mode)
			putTest(h.t, h.fs, name+".new", []byte("fixture"), 0600)
			if e := h.fs.Rename(name+".new", name, true); e != nil {
				h.t.Fatal(e)
			}
		}
	}
	return []byte("happy-native-management-tls-v1:verified\n"), nil
}
func TestStoppedManagementTLSCheck(t *testing.T) {
	for _, mode := range []string{"stable", "running", "missing", "public", "old", "empty", "extra", "boot", "management-ca.pem", "management-tls.json", "state.json.lock"} {
		t.Run(mode, func(t *testing.T) {
			base, _ := transitionFixture(t)
			data := ProductionPaths().Data
			putTest(t, base.fs, path.Join(data, "management-tls.json"), []byte("fixture"), 0600)
			if mode != "missing" {
				perm := uint32(0600)
				if mode == "public" {
					perm = 0644
				}
				putTest(t, base.fs, path.Join(data, "management-ca.pem"), []byte("fixture"), perm)
			}
			if mode == "running" {
				base.snap.Unit.MainPID = 77
				base.snap.StoppedVerified = false
			}
			h := &tlsCheckFixture{base, t, mode, 0}
			before := publicGate(t, base)
			got, err := CheckManagementTLS(context.Background(), h)
			if mode == "stable" {
				if err != nil || got.Status != "verified" || got.Code != "" {
					t.Fatal(got, err)
				}
			} else if err == nil || got.Status != "refused" || got.Code == "" {
				t.Fatal(got, err)
			}
			calls := 2
			if mode == "running" || mode == "missing" || mode == "public" {
				calls = 0
			}
			if h.calls != calls || len(h.actions) != 0 || len(h.fs.locks) != 0 || before != publicGate(t, base) {
				t.Fatal("unexpected action or leaked lock", h.calls, h.actions)
			}
		})
	}
}
