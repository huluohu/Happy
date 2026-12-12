//go:build linux && (happy_managed_stcp_owner || happy_managed_stcp_helper)

package frpingress

import (
	"os"
	"reflect"
	"syscall"
	"testing"
)

func TestManagedOwnerHelperCommandPinsOnlyFixedArgumentsAndFDs(t *testing.T) {
	a, b, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	defer b.Close()
	c, d, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	defer d.Close()
	policy, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer policy.Close()
	cmd := managedOwnerCommand(a, c, d, policy, b)
	if cmd.Path != "/proc/self/fd/7" ||
		!reflect.DeepEqual(cmd.Args, []string{"/proc/self/fd/7", "serve-inherited-owner-v1"}) ||
		!reflect.DeepEqual(cmd.Env, []string{"LANG=C"}) ||
		!reflect.DeepEqual(cmd.ExtraFiles, []*os.File{a, c, d, policy, b}) ||
		cmd.SysProcAttr == nil || cmd.SysProcAttr.Pdeathsig != syscall.SIGKILL {
		t.Fatal("reviewed managed FRP helper process layout changed")
	}
}
