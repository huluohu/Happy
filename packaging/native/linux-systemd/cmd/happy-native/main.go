package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"happy.local/happy/packaging/native/linux-systemd/internal/native"
)

type command struct {
	Name, Operation, Bundle, Pin, ServiceUser, ReuseRetained                           string
	BackupID, ReceiptSHA256                                                            string
	RegistrationSHA256                                                                 string
	ManagerSHA256, QualificationSHA256, SignerSHA256, ReviewPublicKey, ReviewSignature string
	TransactionID, Action, Inventory, ReleaseID, Out                                   string
	EnableAtBoot                                                                       bool
	ReleaseSequence                                                                    uint64
}

var cliRegistrationSHA256 = regexp.MustCompile("^[0-9a-f]{64}$")
var cliBaiduReviewSignature = regexp.MustCompile("^[0-9a-f]{128}$")
var cliIdentifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func validCLIIdentifier(s string) bool {
	return cliIdentifier.MatchString(s) && !strings.Contains(s, "..")
}
func parseCommand(args []string) (command, error) {
	var c command
	bad := errors.New("invalid_command_input")
	if len(args) == 0 {
		return c, bad
	}
	c.Name = args[0]
	f := flag.NewFlagSet(c.Name, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	bundle := func() { f.StringVar(&c.Bundle, "bundle", "", ""); f.StringVar(&c.Pin, "bundle-sha256", "", "") }
	switch c.Name {
	case "preflight":
		bundle()
		f.StringVar(&c.Operation, "operation", "", "")
		f.StringVar(&c.ReuseRetained, "reuse-retained", "", "")
		f.StringVar(&c.ServiceUser, "service-user", "", "")
	case "install":
		bundle()
		f.StringVar(&c.ServiceUser, "service-user", "", "")
		f.StringVar(&c.ReuseRetained, "reuse-retained", "", "")
	case "start":
		f.BoolVar(&c.EnableAtBoot, "enable-at-boot", false, "")
	case "upgrade", "review-first-owner":
		bundle()
	case "reconcile", "check-upgrade-backup":
		f.StringVar(&c.TransactionID, "transaction", "", "")
	case "baidu-review-signing-input":
	case "pack-baidu-readonly-review":
		f.StringVar(&c.ReviewPublicKey, "public-key", "", "")
		f.StringVar(&c.ReviewSignature, "signature", "", "")
	case "provision-baidu-readonly":
		f.StringVar(&c.Pin, "bundle-sha256", "", "")
		f.StringVar(&c.SignerSHA256, "signer-sha256", "", "")
	case "review-baidu-readonly":
		f.StringVar(&c.ManagerSHA256, "manager-sha256", "", "")
		f.StringVar(&c.QualificationSHA256, "qualification-sha256", "", "")
	case "reconcile-baidu-readonly":
		f.StringVar(&c.TransactionID, "transaction", "", "")
		f.StringVar(&c.Action, "action", "", "")
	case "settle":
		f.StringVar(&c.TransactionID, "transaction", "", "")
		f.StringVar(&c.Action, "action", "", "")
		bundle()
	case "bundle":
		f.StringVar(&c.Inventory, "inventory", "", "")
		f.StringVar(&c.ReleaseID, "release-id", "", "")
		f.Uint64Var(&c.ReleaseSequence, "release-sequence", 0, "")
		f.StringVar(&c.Out, "out", "", "")
	case "check-app-backup":
		f.StringVar(&c.BackupID, "backup-id", "", "")
		f.StringVar(&c.ReceiptSHA256, "receipt-sha256", "", "")
	case "check-enrolled-media":
		f.StringVar(&c.RegistrationSHA256, "registration-sha256", "", "")
	case "stop", "disable-at-boot", "uninstall", "diagnose", "service-check", "baidu-managed-service-check", "start-baidu-managed", "stop-baidu-managed", "select-baidu-readonly", "disable-baidu-readonly", "backup-app", "check-management-tls":
	default:
		return c, bad
	}
	f.VisitAll(func(option *flag.Flag) { option.Value = &singleOption{Value: option.Value} })
	if err := f.Parse(args[1:]); err != nil || f.NArg() != 0 {
		return c, bad
	}
	switch c.Name {
	case "review-baidu-readonly":
		for _, pin := range []string{c.ManagerSHA256, c.QualificationSHA256} {
			if !cliRegistrationSHA256.MatchString(pin) || pin == strings.Repeat("0", 64) {
				return c, bad
			}
		}
	case "pack-baidu-readonly-review":
		if !cliRegistrationSHA256.MatchString(c.ReviewPublicKey) || !cliBaiduReviewSignature.MatchString(c.ReviewSignature) {
			return c, bad
		}
	case "provision-baidu-readonly":
		for _, pin := range []string{c.Pin, c.SignerSHA256} {
			if !cliRegistrationSHA256.MatchString(pin) || pin == strings.Repeat("0", 64) {
				return c, bad
			}
		}
	case "reconcile-baidu-readonly":
		if !validCLIIdentifier(c.TransactionID) || (c.Action != "check" && c.Action != "rollback") {
			return c, bad
		}
	case "check-app-backup":
		if !validCLIIdentifier(c.BackupID) || !cliRegistrationSHA256.MatchString(c.ReceiptSHA256) {
			return c, bad
		}
	case "check-enrolled-media":
		if c.RegistrationSHA256 != "" && !cliRegistrationSHA256.MatchString(c.RegistrationSHA256) {
			return c, bad
		}
	case "preflight":
		if c.ReuseRetained != "" && (c.Operation != "install" || !validCLIIdentifier(c.ReuseRetained)) {
			return c, bad
		}
		if c.Operation != "install" && c.Operation != "upgrade" {
			return c, bad
		}
		// Upgrade checks the already installed owner; it cannot select a
		// different account just for preflight.
		if c.Operation == "upgrade" {
			hasServiceUser := false
			f.Visit(func(option *flag.Flag) {
				if option.Name == "service-user" {
					hasServiceUser = true
				}
			})
			if hasServiceUser {
				return c, bad
			}
		}
		if c.Bundle == "" || c.Pin == "" {
			return c, bad
		}
	case "install":
		if c.Bundle == "" || c.Pin == "" || c.ServiceUser == "" || (c.ReuseRetained != "" && !validCLIIdentifier(c.ReuseRetained)) {
			return c, bad
		}
	case "upgrade", "review-first-owner":
		if c.Bundle == "" || c.Pin == "" {
			return c, bad
		}
	case "reconcile", "check-upgrade-backup":
		if !validCLIIdentifier(c.TransactionID) {
			return c, bad
		}
	case "settle":
		if !validCLIIdentifier(c.TransactionID) {
			return c, bad
		}
		switch native.SettlementAction(c.Action) {
		case native.FinishInstall, native.FinishUninstall, native.RestoreOldSelection, native.RestoreVerifiedApplication, native.CompleteReady, native.StopSelected, native.StartSelected, native.LeaveStopped:
		default:
			return c, bad
		}
		if (c.Bundle == "") != (c.Pin == "") || (c.Bundle != "" && c.Action != string(native.FinishInstall)) {
			return c, bad
		}
	case "bundle":
		if c.Inventory == "" || !validCLIIdentifier(c.ReleaseID) || c.ReleaseSequence == 0 || c.Out == "" {
			return c, bad
		}
	}
	return c, nil
}

// Exit codes: 0 complete/report; 2 input/format; 3 refusal (including
// unavailable); 4 known partial changes; 5 uncertain effect or durability.
func commandExitCode(out native.Outcome, err error) int {
	if errors.Is(err, native.ErrOutcomeUnknown) {
		return 5
	}
	if errors.Is(err, native.ErrUnavailable) {
		return 3
	}
	if err != nil {
		if errors.Is(err, native.ErrChangesApplied) || out.Status == "install_partial" || out.Status == "stop_partial" {
			return 4
		}
		return 3
	}
	return 0
}
func emitOutcome(w io.Writer, out native.Outcome, err error) int {
	if errors.Is(err, native.ErrOutcomeUnknown) {
		out.Status = out.Operation + "_unknown"
		out.Code = "outcome_unknown"
	}
	if e := json.NewEncoder(w).Encode(out); e != nil {
		return 5
	}
	return commandExitCode(out, err)
}
func unavailable(w io.Writer, operation string) int {
	return emitOutcome(w, native.Outcome{Operation: operation, Status: "refused", Code: "operation_not_implemented", AllowedActions: []native.SettlementAction{}}, native.ErrUnavailable)
}
func run(args []string, out io.Writer) int { return runWithInput(args, nil, out) }

func runWithInput(args []string, input io.Reader, out io.Writer) int {
	if code, handled := showHelp(args, out); handled {
		return code
	}
	c, e := parseCommand(args)
	if e != nil {
		return 2
	}
	ctx := context.Background()
	switch c.Name {
	case "bundle":
		return runBundle(c, out)
	case "baidu-review-signing-input", "pack-baidu-readonly-review":
		if input == nil {
			return 2
		}
		raw, err := io.ReadAll(io.LimitReader(input, native.BaiduReviewProposalMax+1))
		if err != nil {
			return 2
		}
		var result []byte
		if c.Name == "baidu-review-signing-input" {
			result, err = native.BaiduReviewSigningInput(raw)
		} else {
			result, err = native.PackBaiduManagedReview(raw, c.ReviewPublicKey, c.ReviewSignature)
		}
		if err != nil {
			return 2
		}
		if n, err := out.Write(result); err != nil || n != len(result) {
			return 5
		}
		return 0
	case "service-check", "baidu-managed-service-check":
		reader, check := native.NewServiceReader, native.ServiceCheck
		if c.Name == "baidu-managed-service-check" {
			reader, check = native.NewBaiduManagedServiceReader, native.ServiceCheckBaiduManaged
		}
		r, e := reader()
		if e == nil {
			e = check(ctx, r)
		}
		if e != nil {
			fmt.Fprintln(out, `{"status":"refused","code":"service_admission_failed"}`)
			return 3
		}
		fmt.Fprintln(out, `{"status":"admitted"}`)
		return 0
	}
	h, e := native.NewControllerHost()
	if e != nil {
		fmt.Fprintln(out, `{"status":"refused","code":"native_root_controller_required"}`)
		return 3
	}
	switch c.Name {
	case "provision-baidu-readonly":
		if input == nil {
			return 2
		}
		raw, err := io.ReadAll(io.LimitReader(input, native.BaiduReviewBundleMax+1))
		if err != nil || len(raw) == 0 || len(raw) > native.BaiduReviewBundleMax {
			return 2
		}
		result, err := native.ProvisionBaiduManagedApproval(ctx, h, raw, c.Pin, c.SignerSHA256)
		return emitOutcome(out, result, err)
	case "review-baidu-readonly":
		raw, err := native.ReviewBaiduManagedApproval(ctx, h, c.ManagerSHA256, c.QualificationSHA256)
		if err != nil {
			fmt.Fprintln(out, `{"status":"refused","code":"baidu_review_unavailable"}`)
			return commandExitCode(native.Outcome{}, err)
		}
		if n, err := out.Write(raw); err != nil || n != len(raw) {
			return 5
		}
		return 0
	case "start-baidu-managed":
		result, e := native.StartBaiduManaged(ctx, h)
		return emitOutcome(out, result, e)
	case "stop-baidu-managed":
		result, e := native.StopBaiduManaged(ctx, h)
		return emitOutcome(out, result, e)
	case "select-baidu-readonly":
		result, e := native.SelectBaiduManaged(ctx, h)
		return emitOutcome(out, result, e)
	case "disable-baidu-readonly":
		result, e := native.DisableBaiduManaged(ctx, h)
		return emitOutcome(out, result, e)
	case "reconcile-baidu-readonly":
		result, e := native.ReadBackBaiduManaged(ctx, h, c.TransactionID, c.Action)
		return emitOutcome(out, result, e)
	}
	if c.Name == "check-management-tls" {
		result, err := native.CheckManagementTLS(ctx, h)
		if e := json.NewEncoder(out).Encode(result); e != nil {
			return 5
		}
		return commandExitCode(native.Outcome{}, err)
	}
	if c.Name == "check-enrolled-media" {
		var result native.MediaCheckResult
		var err error
		if c.RegistrationSHA256 != "" {
			result, err = native.CheckEnrolledMediaForRegistration(ctx, h, c.RegistrationSHA256)
		} else {
			result, err = native.CheckEnrolledMedia(ctx, h)
		}
		if e := json.NewEncoder(out).Encode(result); e != nil {
			return 5
		}
		return commandExitCode(native.Outcome{}, err)
	}
	if c.Name == "check-app-backup" {
		result, err := native.CheckAppBackup(ctx, h, c.BackupID, c.ReceiptSHA256)
		if e := json.NewEncoder(out).Encode(result); e != nil {
			return 5
		}
		return commandExitCode(native.Outcome{}, err)
	}
	if c.Name == "backup-app" {
		result, err := native.BackupApp(ctx, h)
		if e := json.NewEncoder(out).Encode(result); e != nil {
			return 5
		}
		return commandExitCode(native.Outcome{}, err)
	}
	var result native.Outcome
	var verified *native.VerifiedBundle
	if c.Bundle != "" {
		file, err := os.Open(c.Bundle)
		if err != nil {
			fmt.Fprintln(out, `{"status":"refused","code":"bundle_unreadable"}`)
			return 3
		}
		defer file.Close()
		verified, err = native.VerifyBundle(file, c.Pin)
		if err != nil {
			fmt.Fprintln(out, `{"status":"refused","code":"bundle_verification_failed"}`)
			return 2
		}
	}
	if c.Name == "review-first-owner" {
		report, err := native.ReviewFirstOwner(ctx, h, verified)
		if writeErr := json.NewEncoder(out).Encode(report); writeErr != nil {
			return 5
		}
		return commandExitCode(native.Outcome{}, err)
	}
	switch c.Name {
	case "uninstall":
		result, e = native.Uninstall(ctx, h)
	case "diagnose":
		result, e = native.Diagnose(ctx, h)
	case "start":
		result, e = native.Start(ctx, h, c.EnableAtBoot)
	case "stop":
		result, e = native.Stop(ctx, h)
	case "disable-at-boot":
		report, err := native.DisableAtBoot(ctx, h)
		if writeErr := json.NewEncoder(out).Encode(report); writeErr != nil {
			return 5
		}
		return commandExitCode(report.Outcome, err)
	case "upgrade":
		result, e = native.Upgrade(ctx, h, verified)
	case "reconcile":
		result, e = native.Reconcile(ctx, h, c.TransactionID)
	case "check-upgrade-backup":
		result, e = native.CheckForwardUpgradeBackup(ctx, h, c.TransactionID)
	case "settle":
		result, e = native.Settle(ctx, h, native.SettleRequest{TransactionID: c.TransactionID, Action: native.SettlementAction(c.Action), Bundle: verified})
	case "install":
		result, e = native.Install(ctx, h, native.InstallRequest{Bundle: verified, ServiceUser: c.ServiceUser, ReuseRetainedID: c.ReuseRetained})
	case "preflight":
		result, e = native.Preflight(ctx, h, c.Operation, native.InstallRequest{Bundle: verified, ServiceUser: c.ServiceUser, ReuseRetainedID: c.ReuseRetained})
	default:
		return unavailable(out, c.Name)
	}
	return emitOutcome(out, result, e)
}
func main() { os.Exit(runWithInput(os.Args[1:], os.Stdin, os.Stdout)) }
