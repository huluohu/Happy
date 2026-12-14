package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"happy.local/happy/internal/core"
)

const smbProfileCheckCommand = "smb-profile-check"

var errSMBProfileCheckUsage = errors.New("smb_profile_check_usage")

// runSMBProfileCheck uses the same admission as native startup, without
// touching identity state, binding a port or enrolling any live account.
func runSMBProfileCheck(ctx context.Context, args []string, out io.Writer) error {
	if len(args) < 3 || (len(args) > 5 && len(args) != 7) {
		return errSMBProfileCheckUsage
	}
	requireDedicated, requireSuspended := false, false
	expectedAccounts := 0
	values := make(map[string]string, 3)
	for _, arg := range args {
		if arg == "--require-dedicated-account-transports" {
			if requireDedicated {
				return errSMBProfileCheckUsage
			}
			requireDedicated = true
			continue
		}
		if arg == "--require-suspended-account-stdin" {
			if requireSuspended {
				return errSMBProfileCheckUsage
			}
			requireSuspended = true
			continue
		}
		name, value, ok := strings.Cut(arg, "=")
		if !ok || value == "" || values[name] != "" {
			return errSMBProfileCheckUsage
		}
		switch name {
		case "--expected-accounts":
			if expectedAccounts != 0 || len(value) != 1 || value[0] < '1' || value[0] > '3' {
				return errSMBProfileCheckUsage
			}
			expectedAccounts = int(value[0] - '0')
		case "--profile", "--data", "--management-listen", "--original-profile", "--original-sha256", "--candidate-sha256":
			values[name] = value
		default:
			return errSMBProfileCheckUsage
		}
	}
	if expectedAccounts != 0 && (!requireDedicated || requireSuspended) {
		return errSMBProfileCheckUsage
	}
	data, address := values["--data"], values["--management-listen"]
	pair := len(args) == 7
	if pair {
		if len(values) != 6 || !requireDedicated || requireSuspended || expectedAccounts != 0 {
			return errSMBProfileCheckUsage
		}
	} else if len(values) != 3 || values["--original-profile"] != "" || values["--original-sha256"] != "" || values["--candidate-sha256"] != "" {
		return errSMBProfileCheckUsage
	}
	if !filepath.IsAbs(data) || filepath.Clean(data) != data || !validManagementAddress(address) {
		return errSMBProfileCheckUsage
	}
	// A local operator supplies one exact account on a private pipe, never
	// through argv or the management API. Do not normalize or echo it.
	var account string
	if requireSuspended {
		if !requireDedicated {
			return errSMBProfileCheckUsage
		}
		var ok bool
		account, ok = core.ReadNativeSMBTarget(os.Stdin)
		if !ok {
			return errSMBProfileCheckUsage
		}
	}
	_, port, _ := net.SplitHostPort(address)
	if pair {
		return checkSMBDedicatedPair(ctx, values, data, port, out)
	}
	var profile core.NativeSMBProfile
	var ready *preparedNativeSMB
	var err error
	transport := ""
	if requireDedicated {
		// Use the startup identity, not a second unbound path lookup.
		// This checks the private snapshot only, never an active listener.
		var startup *core.NativeSMBStartup
		profile, startup, err = core.OpenNativeSMBStartup(values["--profile"], data, port)
		if err != nil {
			return err
		}
		// The fresh template covers only the default loopback read-only share.
		wrongScope := expectedAccounts != 0 && (profile.Version != 1 || profile.PrivateLAN != nil ||
			len(profile.AdditionalShares) != 0 || profile.PersistentWorkspace != nil)
		if wrongScope || !profile.DedicatedAccountTransports || (requireSuspended && (profile.Version != 2 || !slices.Contains(profile.SuspendedAccounts, account))) {
			startup.Close()
			return errors.New("smb_native_profile_invalid")
		}
		ready, err = prepareApprovedNativeSMB(ctx, profile, startup)
		transport = " dedicated_account_transports=true"
		if requireSuspended {
			transport += " suspended_account_verified=true"
		}
	} else {
		profile, err = core.LoadNativeSMBProfile(values["--profile"], data, port)
		if err != nil {
			return err
		}
		ready, err = prepareManagedNativeSMB(ctx, profile)
	}
	if err != nil {
		return err
	}
	defer clear(ready.watch.key[:])
	defer ready.workspace.close()
	shares := 1 + len(ready.extraShares)
	if ready.workspace != nil {
		shares++
	}
	// Count admitted accounts rather than paths in a template.
	if expectedAccounts != 0 && ready.accountCount != expectedAccounts {
		return errors.New("smb_native_profile_invalid")
	}
	if len(profile.SuspendedAccounts) > 0 {
		_, err = fmt.Fprintf(out, "smb_profile_snapshot_verified shares=%d accounts=%d suspended=%d%s listeners_not_checked\n", shares, ready.accountCount, len(profile.SuspendedAccounts), transport)
		return err
	}
	_, err = fmt.Fprintf(out, "smb_profile_snapshot_verified shares=%d accounts=%d%s listeners_not_checked\n",
		shares, ready.accountCount, transport)
	return err
}

// Hold both profile identities across the ordinary offline snapshot. No
// listener, owner approval, startup selection or persistent receipt is created.
func checkSMBDedicatedPair(ctx context.Context, values map[string]string, data, port string, out io.Writer) error {
	old, source, err := core.OpenNativeSMBStartup(values["--original-profile"], data, port)
	if err != nil {
		return err
	}
	defer source.Close()
	next, candidate, err := core.OpenNativeSMBStartup(values["--profile"], data, port)
	if err != nil {
		return err
	}
	defer candidate.Close()
	matches := func() bool {
		return source.DedicatedCandidateMatches(old, values["--original-sha256"], candidate, next, values["--candidate-sha256"])
	}
	if ctx.Err() != nil || !matches() {
		return errors.New("smb_native_profile_invalid")
	}
	ready, err := prepareManagedNativeSMB(ctx, next)
	if err != nil {
		return err
	}
	defer ready.workspace.close()
	defer clear(ready.watch.key[:])
	if !ready.watch.current(ctx) || !matches() || ctx.Err() != nil {
		return errors.New("smb_native_profile_invalid")
	}
	_, err = fmt.Fprintln(out, "smb_dedicated_pair_matches approval_not_checked listeners_not_checked")
	return err
}
