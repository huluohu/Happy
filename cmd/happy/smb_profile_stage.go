package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"happy.local/happy/internal/core"
)

const smbStageCommand = "smb-profile-stage-suspension"
const smbStageDedicatedCommand = "smb-profile-stage-dedicated"

var errSMBStageUsage = errors.New("smb_stage_usage")

// This command prepares a distinct owner-reviewed candidate; it never
// selects it for startup or asserts that any listener has stopped.
func runSMBStageSuspension(ctx context.Context, args []string, input *os.File, out io.Writer) error {
	return runSMBStageCandidate(ctx, args, input, out, false)
}

func runSMBStageDedicated(ctx context.Context, args []string, out io.Writer) error {
	return runSMBStageCandidate(ctx, args, nil, out, true)
}

func runSMBStageCandidate(ctx context.Context, args []string, input *os.File, out io.Writer, dedicated bool) error {
	if runtime.GOOS != "linux" || os.Getuid() == 0 || os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() || len(args) != 6 || ctx.Err() != nil {
		return errSMBStageUsage
	}
	values := map[string]string{}
	confirm := false
	for _, arg := range args {
		if arg == "--confirm-offline-candidate" && !confirm {
			confirm = true
			continue
		}
		key, value, ok := strings.Cut(arg, "=")
		if !ok || value == "" || values[key] != "" {
			return errSMBStageUsage
		}
		switch key {
		case "--profile", "--data", "--management-listen", "--reviewed-profile-sha256", "--candidate":
			values[key] = value
		default:
			return errSMBStageUsage
		}
	}
	data, address := values["--data"], values["--management-listen"]
	if !confirm || !filepath.IsAbs(data) || filepath.Clean(data) != data || !validManagementAddress(address) {
		return errSMBStageUsage
	}
	var account string
	if !dedicated {
		var ok bool
		account, ok = core.ReadNativeSMBTarget(input)
		if !ok {
			return errSMBStageUsage
		}
	}
	_, port, _ := net.SplitHostPort(address)
	profile, startup, err := core.OpenNativeSMBStartup(values["--profile"], data, port)
	if err != nil {
		return errors.New("smb_stage_unavailable")
	}
	defer startup.Close()
	pin := values["--reviewed-profile-sha256"]
	if profile.DedicatedAccountTransports == dedicated || !startup.MatchesProfileSHA256(pin) || !startup.Current(profile) {
		return errors.New("smb_stage_unavailable")
	}
	// Keep the approved original and the workspace lease alive until after
	// publication. The regular check closes its snapshot before returning.
	candidateMode := profile
	if dedicated {
		candidateMode.DedicatedAccountTransports = true
	}
	ready, err := prepareManagedNativeSMB(ctx, candidateMode)
	if err != nil {
		return errors.New("smb_stage_unavailable")
	}
	defer ready.workspace.close()
	defer clear(ready.watch.key[:])
	current := func() bool { return ready.watch.current(ctx) }
	result := "smb_suspension_candidate_staged review_required not_applied"
	if dedicated {
		err = startup.StageDedicated(profile, pin, values["--candidate"], current)
		result = "smb_dedicated_candidate_staged review_required not_applied"
	} else {
		err = startup.StageSuspension(profile, pin, values["--candidate"], account, ready.admission, current)
	}
	if err != nil {
		return err
	}
	if _, err = fmt.Fprintln(out, result); err != nil {
		return errors.New("smb_stage_unconfirmed")
	}
	return nil
}
