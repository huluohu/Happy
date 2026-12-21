package main

import (
	"errors"
	"flag"
	"io"
	"strings"
)

// Let flag parse values (including flag-looking filenames and boolean forms)
// before enforcing a single nonempty value for each supplied option.
type singleOption struct {
	flag.Value
	seen bool
}

func (v *singleOption) Set(value string) error {
	if v.seen {
		return errors.New("duplicate option")
	}
	// An empty expansion is not an omitted option: it must not turn
	// retained reuse into a fresh install or discard settlement pins.
	if value == "" {
		return errors.New("empty option")
	}
	v.seen = true
	return v.Value.Set(value)
}

func (v *singleOption) IsBoolFlag() bool {
	b, ok := v.Value.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}

var usage = []struct{ name, args, detail string }{
	{"preflight", "--operation install --bundle FILE --bundle-sha256 SHA256 --service-user NAME [--reuse-retained ID]\n       happy-native preflight --operation upgrade --bundle FILE --bundle-sha256 SHA256", "Check eligibility without installing. Upgrade uses the installed owner."},
	{"install", "--bundle FILE --bundle-sha256 SHA256 --service-user NAME [--reuse-retained ID]", "Install stopped using an existing dedicated nonroot account."},
	{"start", "[--enable-at-boot]", "Start the selected release. Omitting the flag preserves existing boot intent."},
	{"disable-at-boot", "", "Disable automatic startup only for an already stopped managed service. Never stops the service."},
	{"stop", "", "Stop the service without changing boot enablement."},
	{"upgrade", "--bundle FILE --bundle-sha256 SHA256", "Use a reviewed forward release for the exact predecessor. For plain HTTP ABI2, use an explicit forward bundle, not a fresh-only or HTTPS bundle."},
	{"uninstall", "", "Remove the managed installation and retain application data."},
	{"diagnose", "", "Read controller observations without changing service state."},
	{"reconcile", "--transaction ID", "Read the transaction and available settlement actions."},
	{"settle", "--transaction ID --action ACTION", "Choose only an allowed action: finish-install, finish-uninstall, restore-old-selection, complete-ready, stop-selected, start-selected or leave-stopped.\nRestore old selection only before the candidate may have run. Use restore-verified-application after a failed forward upgrade to retain failed data and recover stopped. Only finish-install accepts [--bundle FILE --bundle-sha256 SHA256]."},
	{"review-first-owner", "--bundle FILE --bundle-sha256 HASH", "Check the approved release is selected in a stopped fresh installation with boot disabled. Does not inspect or initialize owner data."},
	{"check-management-tls", "", "Check the stopped installation's private loopback TLS certificate and CA. Does not enable HTTPS or start the service."},
	{"check-enrolled-media", "[--registration-sha256 SHA256]", "Verify the enrolled external folder store of an already stopped installation. Supply the independently retained registrationSHA256 from folders-enroll to require that exact registration. Read-only; not disk identity, restore approval or a boot guarantee."},
	{"backup-app", "", "Back up application data only when stopped and boot-disabled. Mounted user files are excluded."},
	{"check-upgrade-backup", "--transaction ID", "Check the original application backup for a stopped, boot-disabled pending forward upgrade after a candidate may have run. Does not restore, change selection, start, or check user files."},
	{"check-app-backup", "--backup-id ID --receipt-sha256 SHA256", "Reverify one existing application-only backup with its independently retained receipt hash, while already stopped. No restore, start, repair or user-file verification."},
	{"service-check", "", "Read-only admission check for the configured service account."},
	{"review-baidu-readonly", "--manager-sha256 SHA256 --qualification-sha256 SHA256", "Write canonical unsigned approval JSON for independent review of a stopped Baidu configuration. Keep it private. Does not sign, install or start Happy."},
	{"baidu-review-signing-input", "", "Read canonical approval JSON on standard input and write binary input for the independent signer. Does not sign or access a service."},
	{"pack-baidu-readonly-review", "--public-key HEX --signature HEX", "Verify the independent signature over the approval on standard input and write a canonical review bundle. No private key or service is accessed."},
	{"provision-baidu-readonly", "--bundle-sha256 SHA256 --signer-sha256 SHA256", "Import an independently signed review bundle from standard input to the stopped installation. Does not start or select the service."},
	{"select-baidu-readonly", "", "Select an independently approved Baidu read-only configuration on a stopped Linux installation. Does not start Happy."},
	{"disable-baidu-readonly", "", "Return a stopped Baidu-managed Linux installation to the original service definition. Does not start Happy."},
	{"start-baidu-managed", "", "Start the already selected and approved Baidu read-only Linux service without enabling automatic startup."},
	{"stop-baidu-managed", "", "Stop the selected Baidu-managed Linux service. Does not switch service definitions."},
	{"reconcile-baidu-readonly", "--transaction ID --action check|rollback", "Check the exact Baidu service-definition transaction or roll it back. Does not start Happy."},
	{"baidu-managed-service-check", "", "Read-only admission check for the selected Baidu-managed Linux service. Does not change its state."},
	{"bundle", "--inventory FILE --release-id ID --release-sequence N --out FILE", "Build and verify an archive without installing it. Output must not exist."},
}

func showHelp(args []string, out io.Writer) (int, bool) {
	var text string
	switch {
	case len(args) == 1 && args[0] == "--help":
		var b strings.Builder
		b.WriteString("Usage: happy-native COMMAND --help\nCommands:\n")
		for _, entry := range usage {
			b.WriteString("  " + entry.name + "\n")
		}
		text = b.String()
	case len(args) == 2 && args[1] == "--help":
		for _, entry := range usage {
			if entry.name == args[0] {
				text = "Usage: happy-native " + strings.TrimSpace(entry.name+" "+entry.args) + "\n" + entry.detail + "\n"
				break
			}
		}
	}
	if text == "" {
		return 0, false
	}
	if n, err := io.WriteString(out, text); err != nil || n != len(text) {
		return 5, true
	}
	return 0, true
}
