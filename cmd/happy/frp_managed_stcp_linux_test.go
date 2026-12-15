//go:build linux && !happy_managed_stcp_helper

package main

import (
	"context"
	"errors"
	"flag"
	"os"
	"strings"
	"testing"

	"happy.local/happy/internal/frpingress"
)

// Also runs in ordinary, untagged Linux builds. No helper is installed, and
// a nil server makes accidental registration in any of these cases fatal.
func TestManagedSTCPNativeOptIn(t *testing.T) {
	if *managedSTCPRoot != "" || *managedSTCPPin != "" || *managedSTCPPreparePins != "" || managedSTCPResumePin != "" {
		t.Skip("a separate reviewed host test is using these options")
	}
	for _, name := range []string{"frp-managed-stcp-dir", "frp-managed-stcp-prepare-pins", "frp-managed-stcp-sha256", "frp-managed-stcp-resume-sha256"} {
		if f := flag.Lookup(name); f == nil || f.DefValue != "" {
			t.Fatalf("missing or active by default: %s", name)
		}
	}
	ctx := context.Background()
	data := t.TempDir()
	for _, native := range []bool{false, true} {
		stop, err := configureOwnerSTCP(ctx, nil, data, native)
		if err != nil || stop == nil {
			t.Fatal("a legacy start without managed options must stay inert")
		}
		stop()
	}
	defer func() {
		*managedSTCPRoot, *managedSTCPPin, *managedSTCPPreparePins, managedSTCPResumePin = "", "", "", ""
	}()
	dir, digest := t.TempDir(), strings.Repeat("11", 32)
	for _, tc := range []struct {
		name, root, approval, prepare, resume string
		native                                bool
	}{
		{"missing root", "", digest, "", "", true},
		{"missing approval", dir, "", "", "", true},
		{"missing approved file", dir, digest, "", "", true},
		{"resume only", "", "", "", digest, true},
		{"prepare and resume", dir, "", digest, digest, true},
		{"prepare and activate", dir, digest, digest, "", true},
		{"non-native", dir, digest, "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			*managedSTCPRoot, *managedSTCPPin = tc.root, tc.approval
			*managedSTCPPreparePins, managedSTCPResumePin = tc.prepare, tc.resume
			stop, err := configureOwnerSTCP(ctx, nil, data, tc.native)
			if !errors.Is(err, frpingress.ErrRetirementUnavailable) || stop != nil {
				t.Fatal("invalid configuration fell back to ordinary startup")
			}
		})
	}
}

type nativeSTCPRegistration struct {
	preparation *frpingress.ManagedSTCPPreparation
}

func (*nativeSTCPRegistration) ConfigureManagedSTCP(*frpingress.ManagedSTCPOwner) {
	panic("preparation must not register a running controller")
}
func (r *nativeSTCPRegistration) ConfigureManagedSTCPPreparation(p *frpingress.ManagedSTCPPreparation) {
	r.preparation = p
}

func TestManagedSTCPNativePreparationFlags(t *testing.T) {
	if *managedSTCPRoot != "" || *managedSTCPPin != "" || *managedSTCPPreparePins != "" || managedSTCPResumePin != "" {
		t.Skip("a separate reviewed host test is using these options")
	}
	defer func() { *managedSTCPRoot, *managedSTCPPreparePins = "", "" }()
	flags := flag.NewFlagSet("happy", flag.ContinueOnError)
	for _, name := range []string{"frp-managed-stcp-dir", "frp-managed-stcp-prepare-pins"} {
		flags.Var(flag.Lookup(name).Value, name, "")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var pins []string
	for _, octet := range []string{"aa", "bb", "cc", "dd", "ee"} {
		pins = append(pins, strings.Repeat(octet, 32))
	}
	if err := flags.Parse([]string{"--frp-managed-stcp-dir=" + dir, "--frp-managed-stcp-prepare-pins=" + strings.Join(pins, ",")}); err != nil {
		t.Fatal(err)
	}
	var recorder nativeSTCPRegistration
	data := t.TempDir()
	for _, tc := range []struct {
		root   string
		native bool
	}{{data, false}, {dir, true}} {
		if stop, err := configureOwnerSTCP(t.Context(), &recorder, tc.root, tc.native); stop != nil || !errors.Is(err, frpingress.ErrRetirementUnavailable) || recorder.preparation != nil {
			t.Fatal("preparation crossed native or profile boundary")
		}
	}
	stop, err := configureOwnerSTCP(t.Context(), &recorder, data, true)
	if err != nil || stop == nil || recorder.preparation == nil {
		t.Fatal("native preparation options did not reach the reviewer")
	}
	defer stop()
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("registering preparation wrote files")
	}
}
