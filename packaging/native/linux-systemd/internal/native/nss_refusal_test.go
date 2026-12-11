package native

import (
	"context"
	"testing"
)

type stockNSSTestHost struct {
	*taskHost
	profile  string
	observed int
}

func (h *stockNSSTestHost) selectServiceUser(_ context.Context, got string) error {
	if got != "happy" {
		panic("wrong synthetic service account")
	}
	_, e := parseLocalAccount(goodOwner(), []byte("happy:x:1001:1001::/nonexistent:/usr/sbin/nologin\n"), []byte("happy:x:1001:\n"), []byte(h.profile))
	return e
}
func (h *stockNSSTestHost) Observe(ctx context.Context) (HostSnapshot, error) {
	h.observed++
	return h.taskHost.Observe(ctx)
}

func TestUnsupportedNSSInstallerReasonWithoutRelaxingAdmission(t *testing.T) {
	t.Parallel()
	base, _, b := installHost(t)
	req := InstallRequest{Bundle: b, ServiceUser: "happy"}
	ctx := context.Background()
	for _, tc := range []struct{ name, profile string }{
		{"signed stock base", "passwd: files systemd\ngroup: files systemd\n"},
		{"not stock merge", "passwd: files systemd\ngroup: files [SUCCESS=merge] systemd\n"},
		{"third party", "passwd: files sss\ngroup: files ldap\n"},
		{"hidden initgroups", "passwd: files\ngroup: files\ninitgroups: files systemd\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &stockNSSTestHost{taskHost: base, profile: tc.profile}
			for _, f := range []func(context.Context, ControllerHost, InstallRequest) (Outcome, error){
				func(ctx context.Context, h ControllerHost, r InstallRequest) (Outcome, error) {
					return Preflight(ctx, h, "install", r)
				},
				Install,
			} {
				out, e := f(ctx, h, req)
				if e == nil || out.Status != "refused" || out.Code != "account_source_not_exclusively_local" ||
					h.observed != 0 || len(base.actions) != 0 || out.TransactionID != "" {
					t.Fatalf("NSS failure not surfaced before custody: %+v %v observed=%d", out, e, h.observed)
				}
			}
		})
	}
	good := &stockNSSTestHost{taskHost: base, profile: "passwd: files\ngroup: files\n"}
	if out, e := Preflight(ctx, good, "install", req); e != nil || out.Status != "preflight_passed" ||
		good.observed != 1 || len(base.actions) != 0 {
		t.Fatalf("canonical local positive control: %+v %v observed=%d", out, e, good.observed)
	}
}
