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
	{"upgrade", "--bundle FILE --bundle-sha256 SHA256", "Use only a verified, supported forward relationship. ABI2 is fresh-install only."},
	{"uninstall", "", "Remove the managed installation and retain application data."},
	{"diagnose", "", "Read controller observations without changing service state."},
	{"reconcile", "--transaction ID", "Read the transaction and available settlement actions."},
	{"settle", "--transaction ID --action ACTION", "Choose only an allowed action: finish-install, finish-uninstall, restore-old-selection, complete-ready, stop-selected, start-selected or leave-stopped.\nOnly finish-install accepts [--bundle FILE --bundle-sha256 SHA256]."},
	{"review-first-owner", "--bundle FILE --bundle-sha256 HASH", "Check the approved release is selected in a stopped fresh installation with boot disabled. Does not inspect or initialize owner data."},
	{"check-management-tls", "", "Check the stopped installation's private loopback TLS certificate and CA. Does not enable HTTPS or start the service."},
	{"check-enrolled-media", "[--registration-sha256 SHA256]", "Verify the enrolled external folder store of an already stopped installation. Supply the independently retained registrationSHA256 from folders-enroll to require that exact registration. Read-only; not disk identity, restore approval or a boot guarantee."},
	{"backup-app", "", "Back up application data only when stopped and boot-disabled. Mounted user files are excluded."},
	{"check-app-backup", "--backup-id ID --receipt-sha256 SHA256", "Reverify one existing application-only backup with its independently retained receipt hash, while already stopped. No restore, start, repair or user-file verification."},
	{"service-check", "", "Read-only admission check for the configured service account."},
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
