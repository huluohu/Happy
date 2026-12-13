package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"

	"happy.local/happy/internal/core"
)

const smbProfileCheckCommand = "smb-profile-check"

var errSMBProfileCheckUsage = errors.New("smb_profile_check_usage")

// runSMBProfileCheck uses the same admission as native startup, without
// touching identity state, binding a port or enrolling any live account.
func runSMBProfileCheck(ctx context.Context, args []string, out io.Writer) error {
	if len(args) != 3 {
		return errSMBProfileCheckUsage
	}
	values := make(map[string]string, len(args))
	for _, arg := range args {
		name, value, ok := strings.Cut(arg, "=")
		if !ok || value == "" || values[name] != "" {
			return errSMBProfileCheckUsage
		}
		switch name {
		case "--profile", "--data", "--management-listen":
			values[name] = value
		default:
			return errSMBProfileCheckUsage
		}
	}
	data, address := values["--data"], values["--management-listen"]
	if !filepath.IsAbs(data) || filepath.Clean(data) != data || !validManagementAddress(address) {
		return errSMBProfileCheckUsage
	}
	_, port, _ := net.SplitHostPort(address)
	profile, err := core.LoadNativeSMBProfile(values["--profile"], data, port)
	if err != nil {
		return err
	}
	ready, err := prepareManagedNativeSMB(ctx, profile)
	if err != nil {
		return err
	}
	defer clear(ready.watch.key[:])
	defer ready.workspace.close()
	shares := 1 + len(ready.extraShares)
	if ready.workspace != nil {
		shares++
	}
	if len(profile.SuspendedAccounts) > 0 {
		_, err = fmt.Fprintf(out, "smb_profile_snapshot_verified shares=%d accounts=%d suspended=%d listeners_not_checked\n", shares, ready.accountCount, len(profile.SuspendedAccounts))
		return err
	}
	_, err = fmt.Fprintf(out, "smb_profile_snapshot_verified shares=%d accounts=%d listeners_not_checked\n",
		shares, ready.accountCount)
	return err
}
