package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"happy.local/happy/console"
	"happy.local/happy/internal/adminsocket"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/davsource"
	"happy.local/happy/internal/dockermanager"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/localai"
	"happy.local/happy/internal/server"
	"happy.local/happy/packaging/native/linux-systemd/bootstrap"
	"happy.local/happy/web"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func validManagementAddress(s string) bool {
	h, p, e := net.SplitHostPort(s)
	n, err := strconv.Atoi(p)
	return e == nil && err == nil && h == "127.0.0.1" && n >= 1024 && n <= 65535 && strconv.Itoa(n) == p
}

// Without a policy file the built-in baseline applies. A policy file that
// cannot be loaded disables new-secret writes, not authentication against an
// already enrolled verifier. Never log file contents or raw errors.
func openGatewayWithPolicy(path, policyPath string) (*core.Gateway, error) {
	return openGatewayWithPolicyCheck(path, policyPath, nil)
}
func openGatewayWithPolicyCheck(path, policyPath string, check func(string) error, management ...managementPolicy) (*core.Gateway, error) {
	options := core.OpenOptions{StartupCheck: check}
	if len(management) > 0 {
		if !validManagementAddress(management[0].address) {
			return nil, fmt.Errorf("invalid_management_address")
		}
		managementHost, p, _ := net.SplitHostPort(management[0].address)
		options.ManagementHost = managementHost
		options.ManagementPort, _ = strconv.Atoi(p)
		options.PrivateNetworkBlocked = management[0].privateBlocked
		options.ManagementNetwork = management[0].network
		options.DockerManager = management[0].dockerManager
		options.LocalAI = management[0].localAI
		if management[0].oidcCredentials != nil {
			options.OIDCCredentials = management[0].oidcCredentials
		}
	}
	var policy *identity.PasswordPolicy
	if policyPath == "" {
		policy, _ = identity.BuiltinPolicy()
	} else if loaded, e := core.LoadAccountPolicy(policyPath); e == nil {
		policy = loaded
	} else {
		log.Print("Local password policy unavailable; new credential writes disabled.")
	}
	options.PasswordPolicy = policy
	return core.OpenWithOptions(path, options)
}

// removeLegacyCredential drops the access-token file earlier releases wrote
// into the data directory. It grants nothing any more, so a leftover that
// cannot be removed is reported without its path and otherwise ignored.
func removeLegacyCredential(directory string) {
	if e := os.Remove(filepath.Join(directory, "access-token")); e != nil && !os.IsNotExist(e) {
		log.Print("Legacy access-token could not be removed; it no longer grants access.")
	}
}

// Flag parsing normally accepts repeated options and stops at "--" or a
// positional argument. An explicit pin must never silently be ignored or
// applied to a replacement profile option. Unpinned deployments are unchanged.
func nativeSMBPinArgsValid(args []string, profile, pin string) bool {
	paths, pins := 0, 0
	for _, arg := range args {
		name, _, _ := strings.Cut(arg, "=")
		switch name {
		case "-smb-native-profile", "--smb-native-profile":
			paths++
		case "-smb-native-profile-sha256", "--smb-native-profile-sha256":
			pins++
		}
	}
	if pins == 0 {
		return pin == ""
	}
	return pins == 1 && paths == 1 && profile != "" && len(pin) == 64
}

func savedSMBPortReservations(port int, management, challenge string) ([]int, error) {
	_, raw, err := net.SplitHostPort(management)
	m, e := strconv.Atoi(raw)
	if err != nil || e != nil || m < 1 || m > 65535 || port < 1024 || port > 65535 || m == port {
		return nil, fmt.Errorf("smb_saved_port_conflict")
	}
	reserved := []int{m, port}
	if challenge != "" {
		_, raw, err = net.SplitHostPort(challenge)
		p, e := strconv.Atoi(raw)
		if err != nil || e != nil || p < 1 || p > 65535 || p == port {
			return nil, fmt.Errorf("acme_native_auto_requires_explicit_recovery_policy")
		}
		reserved = append(reserved, p)
	}
	return reserved, nil
}

func run() error {
	const selectedCommand = "baidu-managed-start"
	if !slices.Contains(os.Args[1:], selectedCommand) {
		return runWithNativeBaidu(nil)
	}
	if len(os.Args) != 2 || os.Args[1] != selectedCommand {
		return fmt.Errorf("baidu_managed_start_refused")
	}
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "HAPPY_BAIDU_NETDISK_") {
			return fmt.Errorf("baidu_managed_start_refused")
		}
	}
	p, err := bootstrap.ReadBaiduManagedForProduct(context.Background())
	if err != nil {
		return fmt.Errorf("baidu_managed_start_refused")
	}
	// Change the Go argument slice, not the original kernel cmdline.
	// The systemd observer therefore checks exactly the selected subcommand.
	saved := os.Args
	defer func() { os.Args = saved }()
	os.Args = []string{os.Args[0], "-listen", "127.0.0.1:16666", "-data", "/var/lib/happy",
		"-password-policy", "/var/lib/happy/password-policy.json", "--management-origin", "https://127.0.0.1:16666",
		"--management-tls-input", "/var/lib/happy/management-tls.json", "--management-trust-ca"}
	return runWithNativeBaidu(&p)
}

func runWithNativeBaidu(managed *core.BaiduNativeProfile) error {
	if handled, err := baiduContainerCLI(os.Args[1:]); handled {
		return err
	}
	if len(os.Args) > 1 && os.Args[1] == containerInitCommand {
		return runContainerInit(os.Args[2:], containerServiceUID, containerServiceGID, os.Stdout, os.Stderr)
	}
	if containerInitRequested(os.Args[1:]) {
		return errContainerInitUsage
	}
	if len(os.Args) > 1 && os.Args[1] == folderInspectCommand {
		return runFolderEnrollmentInspect(os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], folderInspectCommand) {
		return errFolderInspectUsage
	}
	if slices.Contains(os.Args[1:], "--native-https-health-v2") {
		if len(os.Args) != 2 || runtime.GOOS != "linux" || os.Geteuid() <= 0 || os.Getegid() <= 0 {
			return errManagementTLSCustody
		}
		return checkNativeHTTPS("/var/lib/happy", "127.0.0.1:16666")
	}
	if slices.Contains(os.Args[1:], nativeTLSCheckFlag) {
		if len(os.Args) != 2 {
			return errManagementTLSCustody
		}
		return inspectNativeManagementTLS("/var/lib/happy", os.Stdout)
	}
	if slices.Contains(os.Args[1:], "--native-restart-inspect-v2") || slices.Contains(os.Args[1:], "--native-restart-inspect-https-v2") {
		if len(os.Args) != 2 {
			return fmt.Errorf("native_restart_arguments_invalid")
		}
		return runNativeRestartInspection(os.Stdout, os.Args[1] == "--native-restart-inspect-https-v2")
	}
	// Only the first token selects the dedicated fixed-role observer.
	if len(os.Args) > 1 && os.Args[1] == dockerStorageObserveCommand {
		return runDockerStorageObserver(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == baiduDataFingerprintCommand {
		return runBaiduDataFingerprint(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == alipanJournalCommand {
		return runAlipanJournal(os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], alipanJournalCommand) {
		return fmt.Errorf("alipan_upload_journal_expected_fingerprint")
	}
	if len(os.Args) > 1 && os.Args[1] == baiduRelayCommand {
		return runBaiduRelay(os.Args[2:])
	}
	if slices.Contains(os.Args[1:], baiduRelayCommand) {
		return fmt.Errorf("baidu_callback_relay_expected_directory_and_callback")
	}
	if len(os.Args) > 1 && os.Args[1] == baiduJournalCommand {
		return runBaiduJournal(os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], baiduJournalCommand) {
		return errBaiduJournalUsage
	}
	if len(os.Args) > 1 && os.Args[1] == oneDrivePairJournalCommand {
		return runOneDrivePairJournal(os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], oneDrivePairJournalCommand) {
		return errOneDrivePairJournalUsage
	}
	if len(os.Args) > 1 && os.Args[1] == nativeSiteACMECommand {
		return runNativeSiteACME(os.Args[2:])
	}
	if slices.Contains(os.Args[1:], nativeSiteACMECommand) {
		return fmt.Errorf("site_acme_expected_profile")
	}
	if len(os.Args) > 1 && os.Args[1] == ownerLoginCheckCommand {
		return runOwnerLoginCheck(os.Args[2:], os.Stdin, os.Stdout)
	}
	if slices.Contains(os.Args[1:], ownerLoginCheckCommand) {
		return errOwnerLoginCheckUsage
	}
	if len(os.Args) > 1 && os.Args[1] == ownerEnrollmentStatusCommand {
		return runOwnerEnrollmentStatus(os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], ownerEnrollmentStatusCommand) {
		return errOwnerEnrollmentStatusUsage
	}
	if len(os.Args) > 1 && os.Args[1] == acmeResumedCertificateCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runACMEResumedCertificate(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], acmeResumedCertificateCommand) {
		return errACMEResumedCertificateUsage
	}
	if len(os.Args) > 1 && os.Args[1] == acmeResumedStatusCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runACMEResumedStatus(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], acmeResumedStatusCommand) {
		return errACMEResumedStatusUsage
	}
	if len(os.Args) > 1 && os.Args[1] == acmeRenewalOutcomeCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runACMERenewalOutcome(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], acmeRenewalOutcomeCommand) {
		return errACMERenewalOutcomeUsage
	}
	if len(os.Args) > 1 && os.Args[1] == acmeRenewalPreflightCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runACMERenewalPreflight(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], acmeRenewalPreflightCommand) {
		return errACMERenewalPreflightUsage
	}

	if len(os.Args) > 1 && os.Args[1] == davSourceCatalogCommand {
		return runDAVSourceCatalogCLI(os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], davSourceCatalogCommand) {
		return errDAVSourceCatalogUsage
	}
	if len(os.Args) > 1 && os.Args[1] == davSourceRegisterCommand {
		return runDAVSourceRegister(os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], davSourceRegisterCommand) {
		return errDAVSourceRegisterUsage
	}
	if len(os.Args) > 1 && os.Args[1] == davSourceDeleteCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runDAVSourceDelete(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], davSourceDeleteCommand) {
		return errDAVSourceDeleteUsage
	}
	if len(os.Args) > 1 && os.Args[1] == davSourceRenameCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runDAVSourceRename(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], davSourceRenameCommand) {
		return errDAVSourceRenameUsage
	}
	if len(os.Args) > 1 && os.Args[1] == davSourceMkdirCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runDAVSourceMkdir(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], davSourceMkdirCommand) {
		return errDAVSourceMkdirUsage
	}
	if len(os.Args) > 1 && os.Args[1] == davSourceCreateCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runDAVSourceCreate(ctx, os.Args[2:], os.Stdin, os.Stdout)
	}
	if slices.Contains(os.Args[1:], davSourceCreateCommand) {
		return errDAVSourceCreateUsage
	}
	if len(os.Args) > 1 && os.Args[1] == davSourceFTPSCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runDAVSourceFTPS(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], davSourceFTPSCommand) {
		return errDAVSourceFTPSUsage
	}
	if len(os.Args) > 1 && os.Args[1] == webdavRecoveryCopyCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runWebDAVRecoveryCopyCLI(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], webdavRecoveryCopyCommand) {
		return errWebDAVRecoveryCopyUsage
	}
	if len(os.Args) > 1 && os.Args[1] == davSyncJobCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runDAVSyncJobCLI(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], davSyncJobCommand) {
		return errDAVSyncJobUsage
	}
	if len(os.Args) > 1 && os.Args[1] == davSourceSnapshotCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runDAVSourceSnapshot(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], davSourceSnapshotCommand) {
		return errDAVSourceSnapshotUsage
	}
	if len(os.Args) > 1 && os.Args[1] == davSourceFetchCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runDAVSourceFetch(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], davSourceFetchCommand) {
		return errDAVSourceFetchUsage
	}
	if len(os.Args) > 1 && os.Args[1] == davSourceQuotaCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runDAVSourceQuota(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], davSourceQuotaCommand) {
		return errDAVSourceQuotaUsage
	}
	if len(os.Args) > 1 && os.Args[1] == davSourceListCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runDAVSourceList(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], davSourceListCommand) {
		return errDAVSourceListUsage
	}
	if len(os.Args) > 1 && os.Args[1] == tlsDeployCommand {
		return runTLSDeploy(os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], tlsDeployCommand) {
		return errTLSDeployUsage
	}
	if len(os.Args) > 1 && os.Args[1] == tlsMapCommand {
		return runTLSMap(os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], tlsMapCommand) {
		return errTLSMapUsage
	}
	if len(os.Args) > 1 && os.Args[1] == tlsHandoffCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runTLSHandoff(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], tlsHandoffCommand) {
		return errTLSHandoffUsage
	}
	if len(os.Args) > 1 && os.Args[1] == tlsConfirmCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runTLSConfirm(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], tlsConfirmCommand) {
		return errTLSConfirmUsage
	}
	if len(os.Args) > 1 && os.Args[1] == frpPeerCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runFRPPeer(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], frpPeerCommand) {
		return errFRPPeerUsage
	}
	if len(os.Args) > 1 && os.Args[1] == acmeDNSIssueCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runACMEDNSIssue(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], acmeDNSIssueCommand) {
		return errACMEDNSIssueUsage
	}
	if len(os.Args) > 1 && os.Args[1] == acmeDNSCheckCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runACMEDNSCheck(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], acmeDNSCheckCommand) {
		return errACMEDNSCheckUsage
	}
	if len(os.Args) > 1 && os.Args[1] == stunDiagnoseCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runSTUNDiagnose(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], stunDiagnoseCommand) {
		return errSTUNDiagnoseUsage
	}
	if len(os.Args) > 1 && os.Args[1] == stunTCPLocalCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runSTUNTCPLocal(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], stunTCPLocalCommand) {
		return fmt.Errorf("stun_tcp_local_usage")
	}
	if len(os.Args) > 1 && os.Args[1] == smbWorkbenchCopyCommand {
		return runSMBWorkbenchCopy(os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], smbWorkbenchCopyCommand) {
		return errSMBWorkbenchCopyUsage
	}
	if len(os.Args) > 1 && os.Args[1] == smbWorkbenchExportCommand {
		return runSMBWorkbenchExport(os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], smbWorkbenchExportCommand) {
		return errSMBWorkbenchExportUsage
	}
	if len(os.Args) > 1 && os.Args[1] == smbWorkbenchImportCommand {
		return runSMBWorkbenchImport(os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], smbWorkbenchImportCommand) {
		return errSMBWorkbenchImportUsage
	}
	if len(os.Args) > 1 && os.Args[1] == smbLocalCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runSMBLocal(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], smbLocalCommand) {
		return fmt.Errorf("smb_local_usage")
	}
	if len(os.Args) > 1 && os.Args[1] == frpLocalCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runLocalFRP(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], frpLocalCommand) {
		return fmt.Errorf("frp_local_usage")
	}
	if len(os.Args) > 1 && os.Args[1] == ordinaryHostApproveCommand {
		return runOrdinaryHostApprove(os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], ordinaryHostApproveCommand) {
		return errOrdinaryHostGrant
	}
	if len(os.Args) > 1 && os.Args[1] == frpNamedNativeCheckCommand {
		return runFRPNamedNativeCheck(os.Args[2:])
	}
	if slices.Contains(os.Args[1:], frpNamedNativeCheckCommand) {
		return errNamedRelayBinding
	}
	if len(os.Args) > 1 && os.Args[1] == frpNamedChooseCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runFRPNamedChoose(ctx, os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == frpNamedInitCommand {
		return runFRPNamedInit(os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], frpNamedInitCommand) || slices.Contains(os.Args[1:], frpNamedChooseCommand) {
		return errNamedRelayBinding
	}
	if len(os.Args) > 1 && os.Args[1] == smbStageCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runSMBStageSuspension(ctx, os.Args[2:], os.Stdin, os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == smbStageDedicatedCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runSMBStageDedicated(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], smbStageCommand) || slices.Contains(os.Args[1:], smbStageDedicatedCommand) {
		return errSMBStageUsage
	}
	if len(os.Args) > 1 && os.Args[1] == smbProfileCheckCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runSMBProfileCheck(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], smbProfileCheckCommand) {
		return errSMBProfileCheckUsage
	}
	if len(os.Args) > 1 && os.Args[1] == smbConfigPreviewCommand {
		return runSMBConfigPreview(os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], smbConfigPreviewCommand) {
		return fmt.Errorf("smb_preview_usage")
	}
	if len(os.Args) > 1 && os.Args[1] == managementTLSCheckCommand {
		return runManagementTLSCheck(os.Args[2:])
	}
	if slices.Contains(os.Args[1:], managementTLSCheckCommand) {
		return errManagementTLSCustody
	}
	if len(os.Args) > 1 && os.Args[1] == folderEnrollCommand {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runFolderEnroll(ctx, os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], folderEnrollCommand) {
		return fmt.Errorf("folders_enrollment_usage")
	}
	if len(os.Args) > 1 && os.Args[1] == folderEnrollmentRootCheckCommand {
		return runFolderEnrollmentRootCheck(os.Args[2:])
	}
	if slices.Contains(os.Args[1:], folderEnrollmentRootCheckCommand) {
		return errFolderEnrollmentRootCheck
	}
	if len(os.Args) > 1 && os.Args[1] == upgradeEnrolledMediaCheckCommand {
		return runUpgradeEnrolledMediaCheck(os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], upgradeEnrolledMediaCheckCommand) {
		return errUpgradeEnrolledMediaCheckUsage
	}
	if len(os.Args) > 1 && os.Args[1] == dockerMountedImportReceiveCommand {
		return runDockerMountedImportReceive(os.Args[2:], os.Stdin)
	}
	if slices.Contains(os.Args[1:], dockerMountedImportReceiveCommand) {
		return errDockerMountedImportReceive
	}
	if len(os.Args) > 1 && os.Args[1] == dockerMountedRestoreReadyCommand {
		return runDockerMountedRestoreReady(os.Args[2:], os.Stdin, os.Stdout)
	}
	if slices.Contains(os.Args[1:], dockerMountedRestoreReadyCommand) {
		return errDockerMountedRestoreReady
	}
	if len(os.Args) > 1 && os.Args[1] == dockerPairRecoveryProjectCommand {
		return runDockerPairRecoveryProjection(os.Args[2:], os.Stdin, os.Stdout)
	}
	if slices.Contains(os.Args[1:], dockerPairRecoveryProjectCommand) {
		return fmt.Errorf("docker_pair_recovery_projection_refused")
	}
	if len(os.Args) > 1 && os.Args[1] == mountedCatalogCheckCommand {
		return runMountedCatalogCheck(os.Args[2:], os.Stdin, os.Stdout)
	}
	if slices.Contains(os.Args[1:], mountedCatalogCheckCommand) {
		return fmt.Errorf("mounted_media_catalog_refused")
	}
	if len(os.Args) > 1 && os.Args[1] == ipdbVerifyCommand {
		return runIPDBVerify(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "ddns-tencent-observe" {
		return runTencentObserve(os.Args[2:])
	}
	if len(os.Args) > 1 && os.Args[1] == passwordPolicyFirstCommand {
		return runPasswordPolicyFirstInstall(os.Args[2:], os.Stdout)
	}
	if slices.Contains(os.Args[1:], passwordPolicyFirstCommand) {
		return fmt.Errorf("first_password_policy_unavailable")
	}
	if len(os.Args) > 1 && os.Args[1] == "password-policy-check" {
		return runPasswordPolicyCheck(os.Args[2:], os.Stdout)
	}
	if accountRequested(os.Args[1:]) {
		return runAccount(os.Args[2:], os.Stdin, os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "version" {
		return runVersion(os.Args[2:], os.Stdout)
	}
	if len(os.Args) > 1 && os.Args[1] == "mcp-catalog" {
		return runMCPCatalog(context.Background(), os.Args[2:], os.Stdout)
	}
	if formalContainerRequested(os.Args[1:]) {
		return runFormalContainerCLI(os.Args[1:])
	}
	// Explicit commands own their operands. On the otherwise-normal service
	// path, a misplaced observer token still refuses before parsing flags.
	if slices.Contains(os.Args[1:], dockerStorageObserveCommand) {
		return errDockerStorageObserverUsage
	}
	var cloudflareInput cloudflareDNSPathFlag
	flag.Var(&cloudflareInput, "ddns-cloudflare-input", "explicit owner-private Cloudflare DNS credential snapshot; enrolled native account only")
	cloudAI := registerCloudInferenceFlags(flag.CommandLine)
	cloudAIRequested := cloudInferenceRequested(os.Args[1:])
	var aiEngine, aiModel, aiResponseProfile, aiEndpointPort, aiEndpointModel localAIPathFlag
	flag.Var(&aiEndpointPort, "local-ai-endpoint-port", "explicit loopback-only inference HTTP port (requires model ID)")
	flag.Var(&aiEndpointModel, "local-ai-endpoint-model", "explicit local inference model:tag (requires loopback port)")
	flag.Var(&aiResponseProfile, "local-ai-response-profile", "native inference response profile: standard (default) or brief; requires fixed assets")
	flag.Var(&aiEngine, "local-ai-engine", "explicit fixed local AI engine absolute path; no PATH or network fallback")
	flag.Var(&aiModel, "local-ai-model", "explicit fixed local AI model absolute path; requires paired engine and enrolled native owner")
	var mcpMode mcpModeFlag
	var mcpFile, mcpFD mcpInputFlag
	flag.Var(&mcpMode, "mcp-stdio", "exclusive local read-only MCP stdio bridge; no management server")
	flag.Var(&mcpFile, "mcp-credential-file", "existing private MCP credential file; never a token argument")
	flag.Var(&mcpFD, "mcp-credential-fd", "inherited MCP credential descriptor >=3; stdin remains protocol-only")
	var acmeInput acmePrepareFlag
	flag.Var(&acmeInput, "acme-prepare-input", "prepare uninstalled key-only native ACME material; controlling TTY required; exclusive mode")
	listen := flag.String("listen", "127.0.0.1:16666", "literal loopback management address")
	containerBind := flag.String("container-bind", "", "explicit container bind: 0.0.0.0 with same port; native default stays loopback")
	managementNetwork := flag.String("container-management-network", "", "explicit management-only RFC1918 CIDR; restricts both socket endpoints, required for container private services")
	managementOrigin := flag.String("management-origin", "", "explicit native HTTPS origin with exact host and management port")
	acmeStartup := bindNativeACMEStartup(flag.CommandLine)
	managementTLSInput := flag.String("management-tls-input", "", "owner-private TLS JSON file; never key bytes in arguments")
	frpPeerStatusDir := flag.String("frp-peer-status-dir", "", "opt-in same-host read-only STCP role status directory for enrolled Linux HTTPS management")
	frpNativeLocalPath := flag.String("frp-native-local-profile", "", "owner-private profile for the native signed loopback FRP supervisor")
	ordinaryFRPProfile := flag.String("frp-ordinary-profile", "", "owner-private Linux profile for separate ordinary TCP FRP children on one local relay")
	smbNativeProfile := flag.String("smb-native-profile", "", "owner-private profile for native localhost-only signed read-only SMB")
	smbNativePin := flag.String("smb-native-profile-sha256", "", "optional lowercase SHA256 of the reviewed native SMB profile bytes")
	smbSavedStart := flag.Bool("smb-start-saved", false, "explicitly start only the approved saved native SMB configuration; never start on save or use a legacy fallback")
	var smbSetupProfile, smbSetupPin, smbSetupMediaPin localAIPathFlag
	flag.Var(&smbSetupProfile, "smb-setup-profile", "explicit private host profile for owner HTTPS review and save only; no SMB listener")
	flag.Var(&smbSetupPin, "smb-setup-profile-sha256", "required SHA256 of the exact SMB setup profile")
	flag.Var(&smbSetupMediaPin, "smb-setup-media-id-sha256", "SHA256 of the preprovisioned owner-private 32-byte .happy-smb-media-id on the dedicated share mount")
	mcpExternalTool := flag.String("mcp-external-approved-tool", "", "one explicitly enrolled zero-argument tool for HTTPS external MCP, optional")
	mcpExternalInput := flag.String("mcp-external-input", "", "opt-in owner-private external MCP connection for native HTTPS management")
	davFilesCollection := flag.String("files-dav-collection", "", "opt-in fixed loopback HTTPS WebDAV collection for enrolled native Files")
	davFilesDelete := flag.String("files-dav-delete-credential", "", "private writer credential for native registered-source single-file deletion")
	davFilesRecovery := flag.String("files-dav-delete-recovery-dir", "", "dedicated private local recovery directory for WebDAV deletion")
	davFilesRename := flag.String("files-dav-rename-credential", "", "private writer credential for native registered-source same-directory file rename")
	davFilesCreate := flag.String("files-dav-create-credential", "", "private writer credential for native registered-source create-only upload")
	davFilesWriter := flag.String("files-dav-mkdir-credential", "", "private writer credential for native registered-source administrator mkdir")
	davFilesSyncWriter := flag.String("files-dav-sync-writer-dir", "", "separate private writer credential directory for optional registered WebDAV directory synchronization")
	davSyncRequested := false
	acmeAutoRequested := false
	davFilesCredentialDir := flag.String("files-dav-credential-dir", "", "optional private per-source WebDAV credential directory outside native data")
	davFilesCredential := flag.String("files-dav-credential", "", "owner-private WebDAV credential JSON outside the native data directory")
	davFilesRegistry := flag.Bool("files-dav-register-ui", false, "enable first-source registration by the native HTTPS owner")
	davFilesRegistered := flag.Bool("files-dav-registered", false, "use the offline registration in the private native Files data directory")
	davFilesCA := flag.String("files-dav-ca", "", "public PEM CA for the fixed native Files WebDAV collection")
	var tlsRotation nativeTLSRotation
	tlsRotation.bind(flag.CommandLine)
	managementTLSReload := flag.Bool("management-tls-reload", false, "opt in to reloading the same owner-private TLS file on the native HTTPS listener")
	managementCA := flag.String("management-ca", "", "healthcheck only: public PEM CA file; omitted uses system roots")
	managementTrustCA := flag.Bool("management-trust-ca", false, "verify the actual static loopback TLS profile against management-ca.pem in its private state before listening")
	probe := flag.Bool("healthcheck", false, "probe local management readiness without opening state or creating credentials")
	data := flag.String("data", "data", "private local state directory")
	serviceMount := registerServiceFolderMount(flag.CommandLine)
	deviceAuthorization := flag.Bool("device-authorization", false, "explicit own-account cross-device authorization; requires native HTTPS, Passkeys and enrolled identity")
	passkeyOrigin := flag.String("passkey-origin", "", "explicit localhost development WebAuthn origin; empty disables Passkey")
	passkeyRPID := flag.String("passkey-rp-id", "", "explicit WebAuthn RP ID; native development currently only localhost")
	alipanWriteProfile := flag.String("alipan-write-profile", "", "opt in: separately enrolled native Alipan owned-reference writing profile")
	alipanReadProfile := flag.String("alipan-read-profile", "", "opt in: private native Alipan read-only owned-reference profile")
	baiduProfile := flag.String("baidu-profile", "", "opt in: owner-private Baidu directory profile")
	baiduRelay := flag.String("baidu-compose-relay", "", "opt in: read-only Baidu socket relay on the qualified local HTTPS Compose profile")
	baiduComposeSync := flag.Bool("baidu-compose-sync", false, "opt in: time-limited add-only Baidu synchronization with the pinned original Compose data and journal")
	baiduManualPin := flag.String("baidu-compose-manual-pin", "", "opt in: manual add-only Baidu writes with original Compose data and journal")
	oneDriveProfile := flag.String("onedrive-profile", "", "opt in: owner-private OneDrive Personal read-only startup profile")
	oneDriveCreateProfile := flag.String("onedrive-create-profile", "", "separate opt-in: OneDrive Personal create-only upload profile")
	rcloneBinary := flag.String("rclone-binary", "", "explicit trusted rclone absolute binary path; no PATH fallback")
	rcloneSHA := flag.String("rclone-sha256", "", "exact provisioned rclone binary SHA256")
	rcloneProvenance := flag.String("rclone-provenance", "", "bounded operator source declaration, not a trust attestation")
	oidcSecrets := flag.String("oidc-secrets", "", "explicit owner-private OIDC secret JSON; restart to replace; never credentials in arguments")
	policyPath := flag.String("password-policy", "", "explicit private local JSON password policy; omitted disables new credential writes")
	identityAction := flag.String("identity-action", "", "local first initialization only; recover/resume disabled without independent authorization")
	identityInput := flag.String("identity-input", "", "explicit owner-private JSON input file; no password in arguments")
	recoveryInspect := flag.String("recovery-inspect", "", "read-only offline assessment of one private candidate file; does not restore or grant access")
	dockerInput := flag.String("docker-input", "", "explicit owner-private pinned mTLS Docker input; fixed HTTPS, private container admission and enrolled full owner; default off")
	terminalProfiles := flag.String("terminal-profiles", "", "explicit owner-private fixed-command terminal profiles; native HTTPS only; not an OS sandbox")
	cloudflaredBinary := flag.String("cloudflared-binary", "", "explicit reviewed restricted .2 binary; no PATH or official-release fallback")
	cloudflaredCredential := flag.String("cloudflared-credentials", "", "owner-private named tunnel JSON snapshot; no inline secrets")
	cloudflaredCA := flag.String("cloudflared-edge-ca", "", "owner-private explicit edge CA PEM snapshot; no ambient root fallback")
	if mcpStdioRequested(os.Args[1:]) || localAIRequested(os.Args[1:]) || cloudflareDNSRequested(os.Args[1:]) || cloudAIRequested {
		// A private MCP or local-model invocation must not let flag's default error/help path
		// echo raw arguments or exit successfully before mode admission.
		flag.CommandLine.Init(flag.CommandLine.Name(), flag.ContinueOnError)
		flag.CommandLine.SetOutput(io.Discard)
		if err := flag.CommandLine.Parse(os.Args[1:]); err != nil {
			if cloudflareDNSRequested(os.Args[1:]) {
				return fmt.Errorf("cloudflare_dns_startup_conflict")
			}
			if cloudAIRequested {
				return fmt.Errorf("cloudai_startup_arguments")
			}
			if !mcpStdioRequested(os.Args[1:]) {
				return fmt.Errorf("localai_startup_conflict")
			}
			return fmt.Errorf("mcp_stdio_conflict")
		}
	} else {
		flag.Parse()
	}
	if acmeStartup.duplicate {
		return fmt.Errorf("acme_native_duplicate_flag")
	}
	if !nativeSMBPinArgsValid(os.Args[1:], *smbNativeProfile, *smbNativePin) {
		return fmt.Errorf("smb_native_profile_invalid")
	}
	if *alipanReadProfile != "" && *alipanWriteProfile != "" {
		return fmt.Errorf("alipan read and write profiles are exclusive")
	}
	if slices.Contains(flag.Args(), ipdbVerifyCommand) {
		return fmt.Errorf("ipdb_verify_usage")
	}
	cloudflareRequested, cloudflareAdmissionError := admitCloudflareDNS(flag.CommandLine, &cloudflareInput, *listen, cloudflareDNSRequested(os.Args[1:]))
	if cloudflareAdmissionError != nil {
		return cloudflareAdmissionError
	}
	if mcpMode.count != 0 || mcpFile.count != 0 || mcpFD.count != 0 || mcpStdioRequested(os.Args[1:]) {
		fd, err := admitMCPStdio(flag.CommandLine, &mcpMode, &mcpFile, &mcpFD)
		if err != nil {
			return err
		}
		return runMCPStdio(mcpFile.value, fd)
	}
	aiRequested, aiAdmissionError := admitLocalAI(flag.CommandLine, &aiEngine, &aiModel, *listen, localAIRequested(os.Args[1:]))
	if cloudAIRequested && localAIRequested(os.Args[1:]) {
		// Conflicting opt-in modes select no AI, never an implicit fallback.
		aiRequested = false
	} else if aiAdmissionError != nil {
		return aiAdmissionError
	}
	cloudProvider := cloudAI.prepare(flag.CommandLine, *listen)
	defer cloudProvider.Close()
	if acmeInput.count != 0 || acmePrepareRequested(os.Args[1:]) {
		if e := admitACMEPrepare(flag.CommandLine, &acmeInput); e != nil {
			return e
		}
		return runACMEPrepare(acmeInput.value, os.Stdout)
	}
	if requested, count := localInteractiveArgv(os.Args[1:]); requested {
		if e := admitLocalInteractive(flag.CommandLine, *identityAction, count); e != nil {
			return e
		}
	}
	passkeyRequested, identityRequested, tlsRequested, terminalRequested, deviceRequested, cloudflaredRequested := false, false, false, false, false, false
	dockerRequested, dockerContainerRequested, davRequested, davFixedRequested := false, false, false, false
	davCredentialRequested, davCredentialDirRequested, mcpExternalRequested, mcpExternalToolRequested, smbNativeRequested, acmeNativeRecoveryRequested, frpNativeRequested := false, false, false, false, false, false, false
	dns01RenewalRequested, ordinaryFRPRequested := false, false
	davWriterRequested, davCreateRequested, davRenameRequested, davDeleteRequested, davRecoveryRequested := false, false, false, false, false
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "cloudflared-binary", "cloudflared-credentials", "cloudflared-edge-ca":
			cloudflaredRequested = true
		case "frp-native-local-profile":
			frpNativeRequested = true
		case "frp-ordinary-profile":
			ordinaryFRPRequested = true
		case "smb-native-profile":
			smbNativeRequested = true
		case "management-acme-renew-dns01":
			dns01RenewalRequested, tlsRequested = true, true
		case "management-acme-renew-http01":
			acmeAutoRequested, tlsRequested = true, true
		case "management-acme-recover":
			acmeNativeRecoveryRequested, tlsRequested = true, true
		case "mcp-external-input":
			mcpExternalRequested = true
		case "mcp-external-approved-tool":
			mcpExternalToolRequested = true
		case "files-dav-registered", "files-dav-register-ui":
			davRequested = true
		case "files-dav-delete-credential":
			davRequested, davDeleteRequested = true, true
		case "files-dav-delete-recovery-dir":
			davRequested, davRecoveryRequested = true, true
		case "files-dav-rename-credential":
			davRequested, davRenameRequested = true, true
		case "files-dav-create-credential":
			davRequested, davCreateRequested = true, true
		case "files-dav-mkdir-credential":
			davRequested, davWriterRequested = true, true
		case "files-dav-credential":
			davRequested, davCredentialRequested = true, true
		case "files-dav-sync-writer-dir":
			davRequested, davSyncRequested = true, true
		case "files-dav-credential-dir":
			davRequested, davCredentialDirRequested = true, true
		case "files-dav-collection", "files-dav-ca":
			davRequested, davFixedRequested = true, true
		case "docker-input":
			dockerRequested = true
		case "container-bind", "container-management-network":
			dockerContainerRequested = true
		case "terminal-profiles":
			terminalRequested = true
		case "management-origin", "management-tls-input", "management-tls-reload", "management-ca", "management-trust-ca", tlsRotationCandidateFlag, tlsRotationPublicFlag, tlsRotationCurrentFlag, tlsRotationNextFlag:
			tlsRequested = true
		case "passkey-origin", "passkey-rp-id":
			passkeyRequested = true
		case "identity-action", "identity-input":
			identityRequested = true
		case "device-authorization":
			deviceRequested = true
		}
	})
	if *probe {
		conflict := false
		flag.Visit(func(f *flag.Flag) {
			if f.Name != "listen" && f.Name != "healthcheck" && f.Name != "passkey-origin" && f.Name != "passkey-rp-id" && f.Name != "management-origin" && f.Name != "management-ca" {
				conflict = true
			}
		})
		if conflict {
			return fmt.Errorf("healthcheck_conflict")
		}
		if tlsRequested {
			if passkeyRequested || *managementOrigin == "" {
				return fmt.Errorf("healthcheck_conflict")
			}
			return checkManagementHTTPS(*listen, *managementOrigin, *managementCA)
		}
		if passkeyRequested {
			if *passkeyOrigin == "" || *passkeyRPID == "" {
				return fmt.Errorf("healthcheck_conflict")
			}
			authority, e := passkeyNativeAuthority(*listen, "", "", *passkeyOrigin, *passkeyRPID)
			if e != nil {
				return e
			}
			return checkManagementHealthAuthority(*listen, authority)
		}
		return checkManagementHealth(*listen)
	}
	if !validServiceFolderMountArgs(flag.CommandLine, os.Args[1:]) {
		return fmt.Errorf("invalid_service_storage_arguments")
	}
	if e := serviceMount.check(flag.CommandLine, *data); e != nil {
		return e
	}
	if e := tlsRotation.validate(flag.CommandLine, *managementTLSReload, *managementTLSInput); e != nil {
		return e
	}
	if *managementTLSReload && (*managementOrigin == "" || *managementTLSInput == "" || dockerContainerRequested || flag.NArg() != 0) {
		return fmt.Errorf("management_tls_reload_requires_native_https")
	}
	if acmeAutoRequested && (acmeStartup.http01 == "" || !acmeNativeRecoveryRequested || acmeStartup.watch || acmeStartup.http01 == *listen) {
		return fmt.Errorf("acme_native_auto_requires_explicit_recovery_policy")
	}
	if acmeStartup.watch && !acmeNativeRecoveryRequested {
		return fmt.Errorf("acme_native_watch_requires_recovery")
	}
	if acmeNativeRecoveryRequested && (acmeStartup.recovery == "" || *managementOrigin == "" || *managementTLSInput == "" || dockerContainerRequested || flag.NArg() != 0 || tlsRotation.enabled() || *managementTLSReload) {
		return fmt.Errorf("acme_native_recovery_requires_native_https")
	}

	if dns01RenewalRequested && (runtime.GOOS != "linux" || acmeStartup.dns01 == "" ||
		*managementOrigin == "" || *managementTLSInput == "" || dockerContainerRequested || flag.NArg() != 0 ||
		identityRequested || acmeNativeRecoveryRequested || *managementTLSReload || tlsRotation.enabled() || acmeStartup.frontend != "" ||
		!outsideMCPManagementData(acmeStartup.dns01, *data)) {
		return fmt.Errorf("dns01_renewal_requires_native_https")
	}

	if *managementCA != "" {
		return fmt.Errorf("management_ca_probe_only")
	}
	var managementTrustCAPath string
	if *managementTrustCA {
		expectedOrigin, expectedBundle, ca, e := managementTLSCustodyPaths(*data, *listen)
		if e != nil || *managementOrigin != expectedOrigin || *managementTLSInput != expectedBundle ||
			dockerContainerRequested || passkeyRequested || identityRequested || flag.NArg() != 0 ||
			*managementTLSReload || tlsRotation.enabled() || acmeNativeRecoveryRequested || dns01RenewalRequested || acmeStartup.frontend != "" {
			return errManagementTLSCustody
		}
		managementTrustCAPath = ca
	}
	if acmeStartup.frontend != "" && (identityRequested || *containerBind != "" || *managementNetwork != "") {
		return fmt.Errorf("frontend_acme_native_required")
	}
	if tlsRequested && identityRequested {
		return fmt.Errorf("management_tls_lifecycle_conflict")
	}
	smbSetupRequested := *smbSavedStart || smbSetupProfile.count != 0 || smbSetupPin.count != 0 || smbSetupMediaPin.count != 0
	if smbSetupRequested && (smbSetupProfile.count != 1 || smbSetupPin.count != 1 || smbSetupMediaPin.count != 1 ||
		smbSetupProfile.value == "" || smbSetupPin.value == "" || smbSetupMediaPin.value == "" || runtime.GOOS != "linux" || smbNativeRequested || identityRequested ||
		flag.NArg() != 0 || *managementOrigin == "" || *managementTLSInput == "" || dockerContainerRequested ||
		*containerBind != "" || *managementNetwork != "" || !validManagementAddress(*listen)) {
		return fmt.Errorf("smb_setup_unavailable")
	}
	ordinaryHostGrant, err := loadOrdinaryHostGrant(*data)
	if err != nil {
		return err
	}
	if ordinaryHostGrant != nil {
		if ordinaryFRPRequested || !ordinaryHostGrant.validateListen(*listen) {
			return errOrdinaryHostGrant
		}
		ordinaryFRPRequested = true
		*ordinaryFRPProfile = ordinaryHostGrant.Profile
	}
	inspectionRequested, inspectionConflict, rcloneRequested := false, acmeStartup.frontend != "" || tlsRequested || terminalRequested || cloudflaredRequested || dockerRequested || davRequested || mcpExternalRequested || mcpExternalToolRequested || smbNativeRequested || smbSetupRequested || frpNativeRequested || ordinaryFRPRequested, false
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "recovery-inspect":
			inspectionRequested = true
		case "rclone-binary", "rclone-sha256", "rclone-provenance":
			rcloneRequested = true
			inspectionConflict = true
		case "passkey-origin", "passkey-rp-id", "identity-action", "identity-input", "password-policy", "oidc-secrets", "device-authorization":
			inspectionConflict = true
		}
	})
	if (*containerBind != "" || *managementNetwork != "") && (inspectionRequested || *identityAction != "" || *identityInput != "") {
		return fmt.Errorf("container_bind_lifecycle_conflict")
	}
	if inspectionRequested {
		if inspectionConflict {
			return fmt.Errorf("recovery_inspection_conflict")
		}
		if *recoveryInspect == "" {
			return fmt.Errorf("recovery_inspection_input_required")
		}
		return runRecoveryInspection(*data, *recoveryInspect, os.Stdout)
	}
	if cloudflaredRequested && identityRequested {
		return fmt.Errorf("cloudflared_startup_lifecycle_conflict")
	}
	if cloudflaredRequested && (*managementOrigin == "" || *cloudflaredBinary == "" || *cloudflaredCredential == "" || *cloudflaredCA == "") {
		return fmt.Errorf("cloudflared_requires_management_https")
	}
	if dockerRequested && identityRequested {
		return fmt.Errorf("docker_startup_lifecycle_conflict")
	}
	if dockerRequested {
		if e := dockerDeploymentAdmission(*listen, *containerBind, *managementNetwork, *managementOrigin, *managementTLSInput, dockerContainerRequested); e != nil {
			return e
		}
		if *dockerInput == "" {
			return fmt.Errorf("docker_requires_management_https")
		}
	}
	if terminalRequested && identityRequested {
		return fmt.Errorf("terminal_startup_lifecycle_conflict")
	}
	if terminalRequested && (*managementOrigin == "" || *terminalProfiles == "") {
		return fmt.Errorf("terminal_requires_management_https")
	}
	if deviceRequested && identityRequested {
		return fmt.Errorf("device_authorization_lifecycle_conflict")
	}
	if deviceRequested && flag.NArg() != 0 {
		return fmt.Errorf("device_authorization_configuration_invalid")
	}
	if e := validateDeviceAuthorizationStartup(*deviceAuthorization, *managementOrigin, *managementTLSInput, *passkeyOrigin, *passkeyRPID); e != nil {
		return e
	}
	if passkeyRequested && identityRequested {
		return fmt.Errorf("passkey_startup_lifecycle_conflict")
	}
	if rcloneRequested && (*identityAction != "" || *identityInput != "") {
		return fmt.Errorf("rclone_startup_lifecycle_conflict")
	}
	if *oidcSecrets != "" && (*identityAction != "" || *identityInput != "") {
		return fmt.Errorf("oidc_credentials_lifecycle_conflict")
	}
	var smbProfile core.NativeSMBProfile
	var smbStartup *core.NativeSMBStartup
	var smbSaved smbSavedStartup
	smbListenerPort := 0
	if smbNativeRequested {
		if *smbNativeProfile == "" || identityRequested || flag.NArg() != 0 || *managementOrigin == "" || *managementTLSInput == "" || dockerContainerRequested || !validManagementAddress(*listen) {
			return fmt.Errorf("smb_native_profile_invalid")
		}
		_, port, _ := net.SplitHostPort(*listen)
		selected, approval, err := core.OpenNativeSMBStartup(*smbNativeProfile, *data, port)
		if err != nil {
			return err
		}
		if *smbNativePin != "" && !approval.MatchesProfileSHA256(*smbNativePin) {
			approval.Close()
			return fmt.Errorf("smb_native_profile_invalid")
		}
		smbProfile, smbStartup = selected, approval
		smbListenerPort = smbProfile.Port
		defer smbStartup.Close()
	}
	var savedNonFRPPorts []int
	if *smbSavedStart {
		_, managementPort, _ := net.SplitHostPort(*listen)
		var err error
		smbSaved, err = prepareNativeSMBSavedStart(smbSetupProfile.value, smbSetupPin.value, smbSetupMediaPin.value, *data, managementPort)
		if err != nil {
			return err
		}
		defer func() {
			if smbSaved != nil {
				smbSaved.Close()
			}
		}()
		smbListenerPort = smbSaved.Port()
		challenge := ""
		if acmeAutoRequested {
			challenge = acmeStartup.http01
		}
		savedNonFRPPorts, err = savedSMBPortReservations(smbListenerPort, *listen, challenge)
		if err != nil {
			return err
		}
		if err = validateSavedSMBNamedPortReservation(*data, savedNonFRPPorts[0], smbListenerPort); err != nil {
			return err
		}
	}
	if ordinaryFRPRequested && (runtime.GOOS != "linux" || *ordinaryFRPProfile == "" || frpNativeRequested || identityRequested || flag.NArg() != 0 ||
		*managementOrigin == "" || *managementTLSInput == "" || dockerContainerRequested || *containerBind != "" || *managementNetwork != "" || !validManagementAddress(*listen)) {
		return fmt.Errorf("frp_ordinary_requires_linux_owner_https")
	}
	var frpNativeProfile core.NativeFRPLocalProfile
	if frpNativeRequested {
		if *frpNativeLocalPath == "" || !validManagementAddress(*listen) || identityRequested || flag.NArg() != 0 ||
			*managementOrigin == "" || *managementTLSInput == "" || dockerContainerRequested {
			return fmt.Errorf("frp_native_local_profile_invalid")
		}
		_, portText, _ := net.SplitHostPort(*listen)
		port, _ := strconv.Atoi(portText)
		profile, err := core.LoadNativeFRPLocalProfile(*frpNativeLocalPath, port)
		if err != nil {
			return err
		}
		if smbListenerPort != 0 && (profile.ControlPort == smbListenerPort || profile.RelayPort == smbListenerPort || profile.TargetPort == smbListenerPort) {
			return fmt.Errorf("frp_native_local_profile_invalid")
		}
		frpNativeProfile = profile
	}
	// A stopped ordinary FRP worker still holds its approved port claims.
	// Verify those claims before binding any listener in saved SMB mode.
	if ordinaryHostGrant != nil {
		if err := ordinaryHostGrant.preflight(savedNonFRPPorts); err != nil {
			return err
		}
	} else if *smbSavedStart && ordinaryFRPRequested {
		if err := validateSavedSMBOrdinaryPortReservation(*ordinaryFRPProfile, savedNonFRPPorts); err != nil {
			return err
		}
	}
	var davWriterRegistry *core.NativeDAVRegistry
	var davRegistry *core.NativeDAVRegistry
	var davOfflineRegistry *core.NativeDAVRegistry
	var davCA *x509.Certificate
	var davCredentials *davsource.Credentials
	var davCredentialDirectory *core.NativeDAVCredentialDirectory
	var davPrivateLAN bool
	var davPrivateIP string
	davEndpoint := *davFilesCollection
	if mcpExternalToolRequested && (!mcpExternalRequested || *mcpExternalTool == "") {
		return fmt.Errorf("mcp_external_configuration")
	}
	if mcpExternalRequested && (*mcpExternalInput == "" || identityRequested || flag.NArg() != 0 || *managementOrigin == "" || *managementTLSInput == "" || dockerContainerRequested) {
		return fmt.Errorf("mcp_external_configuration")
	}
	if davRequested {
		if davSyncRequested && (!*davFilesRegistry || !davCredentialDirRequested || *davFilesSyncWriter == "") {
			return davsource.ErrInput
		}
		if identityRequested || flag.NArg() != 0 || *managementOrigin == "" || *managementTLSInput == "" ||
			dockerContainerRequested || (*davFilesRegistered && davFixedRequested) ||
			(*davFilesRegistry && (*davFilesRegistered || davFixedRequested)) ||
			(!*davFilesRegistered && !davFixedRequested && !*davFilesRegistry) ||
			(davFixedRequested && (davEndpoint == "" || *davFilesCA == "")) || (davCredentialDirRequested && (davCredentialRequested || davFixedRequested || *davFilesCredentialDir == "")) {
			return fmt.Errorf("dav_source_config")
		}
		if davWriterRequested && (!*davFilesRegistered || *davFilesWriter == "" || *davFilesWriter == *davFilesCredential || davCredentialDirRequested) ||
			davCreateRequested && (!*davFilesRegistered || *davFilesCreate == "" || *davFilesCreate == *davFilesCredential || davCredentialDirRequested) ||
			davRenameRequested && (!*davFilesRegistered || *davFilesRename == "" || *davFilesRename == *davFilesCredential || davCredentialDirRequested) {
			return fmt.Errorf("dav_source_config")
		}
		if davDeleteRequested != davRecoveryRequested || davDeleteRequested &&
			(!*davFilesRegistered || *davFilesDelete == "" || *davFilesDelete == *davFilesCredential || davCredentialDirRequested || *davFilesRecovery == "") {
			return fmt.Errorf("dav_source_config")
		}
		_, port, err := net.SplitHostPort(*listen)
		if err != nil {
			return fmt.Errorf("dav_source_config")
		}
		if *davFilesRegistry {
			davRegistry, err = core.OpenNativeDAVRegistry(*data, port)
			if err == nil {
				var selected *core.NativeDAVSelection
				selected, err = davRegistry.Load()
				if err == nil && selected != nil {
					davEndpoint, davPrivateLAN, davPrivateIP = selected.Collection, selected.PrivateLAN, selected.PrivateIP
					davCA, err = x509.ParseCertificate(selected.CA)
				}
			}
		} else if *davFilesRegistered {
			davOfflineRegistry, err = core.OpenNativeDAVRegistry(*data, port)
			if err == nil {
				var selected *core.NativeDAVSelection
				selected, err = davOfflineRegistry.Load()
				if err == nil && selected == nil {
					err = davsource.ErrInput
				}
				if err == nil {
					davEndpoint, davPrivateLAN, davPrivateIP = selected.Collection, selected.PrivateLAN, selected.PrivateIP
					davCA, err = x509.ParseCertificate(selected.CA)
				}
			}
		} else {
			davCA, err = loadDAVSourceCA(*davFilesCA)
		}
		if err != nil {
			return err
		}
		if davEndpoint != "" {
			if err := davsource.ValidateNative(davEndpoint, davCA, port, davPrivateLAN, davPrivateIP); err != nil {
				return err
			}
		}
		if davCredentialRequested {
			davCredentials, err = core.LoadNativeDAVSourceCredentials(*davFilesCredential, *data, davEndpoint, davCA, davPrivateLAN, davPrivateIP)
			if err != nil {
				return err
			}
		}
		if davCredentialDirRequested {
			davCredentialDirectory, err = core.OpenNativeDAVCredentialDirectory(*davFilesCredentialDir, *data)
			if err != nil {
				return err
			}
			if davEndpoint != "" {
				davCredentials, err = davCredentialDirectory.Load(core.NativeDAVSelection{Version: 1, Collection: davEndpoint, CA: davCA.Raw, PrivateLAN: davPrivateLAN, PrivateIP: davPrivateIP})
				if err != nil {
					return err
				}
			}
		}
		if davWriterRequested || davCreateRequested || davRenameRequested || davDeleteRequested {
			davWriterRegistry, err = core.OpenNativeDAVRegistry(*data, port)
			if err != nil {
				return err
			}
		}

	}
	if *identityAction != "" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runLocalIdentity(ctx, *data, *identityAction, *identityInput, *policyPath, os.Stdout)
	}
	if *identityInput != "" {
		return fmt.Errorf("identity-input requires identity-action")
	}
	bind, e := managementBindAddress(*listen, *containerBind)
	if e != nil {
		return e
	}
	authority, e := managementNativeAuthority(*listen, *containerBind, *managementNetwork, *managementOrigin, *managementTLSInput, *passkeyOrigin, *passkeyRPID)
	if e != nil {
		return e
	}
	var managementTLS *core.ManagementTLS
	var dns01Renewal *core.OwnedDNS01Renewal
	// The existing private HTTPS storage deployment can accept an
	// owner-approved certificate handoff into its own persistent TLS file.
	// It does not opt into native file watching or accept new start flags.
	containerTLSReceiver := !tlsRotation.enabled() && !acmeNativeRecoveryRequested && !dns01RenewalRequested &&
		containerManagedTLSReceiver(*data, *managementTLSInput, *managementOrigin, *containerBind, *managementNetwork)
	if *managementOrigin != "" && !acmeNativeRecoveryRequested {
		if dns01RenewalRequested {
			dns01Renewal, e = core.PinOwnedDNS01Renewal(acmeStartup.dns01, *managementOrigin, *managementTLSInput)
			if e != nil {
				return e
			}
			defer dns01Renewal.Close()
			managementTLS, e = dns01Renewal.Load(context.Background())
		} else if tlsRotation.enabled() {
			managementTLS, e = core.LoadScheduledManagementTLS(*managementTLSInput, *managementOrigin, tlsRotation.current, tlsRotation.approved)
		} else if *managementTLSReload {
			managementTLS, e = core.LoadReloadableManagementTLS(*managementTLSInput, *managementOrigin)
		} else {
			if containerTLSReceiver {
				managementTLS, e = core.LoadReloadableManagementTLS(*managementTLSInput, *managementOrigin)
				// Existing static HTTPS may intentionally omit a qualifying
				// CA chain. Preserve it without enabling managed activation.
				containerTLSReceiver = e == nil
			}
			if !containerTLSReceiver {
				managementTLS, e = core.LoadManagementTLS(*managementTLSInput, *managementOrigin)
			}
		}
		if e != nil {
			return e
		}
		defer managementTLS.Close()
	}
	if managementTrustCAPath != "" && (managementTLS == nil || managementTLS.VerifyPrivateTrustCA(managementTrustCAPath) != nil) {
		return errManagementTLSCustody
	}
	var admission func(net.Addr, net.Addr) bool
	if *managementNetwork != "" {
		if *containerBind == "" {
			return fmt.Errorf("container_management_network_requires_bind")
		}
		admission, e = managementNetworkAdmission(*managementNetwork)
		if e != nil {
			return e
		}
	}
	var aiRunner *localai.Runner
	aiStartupContext := context.Background()
	if aiRequested {
		var stopLoad context.CancelFunc
		aiStartupContext, stopLoad = signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
		defer stopLoad()
		if aiEndpointPort.count != 0 {
			port, _ := strconv.Atoi(aiEndpointPort.value) // validated during private admission
			aiRunner, e = localai.OpenLoopback(port, aiEndpointModel.value, aiResponseProfile.value == "brief")
		} else {
			aiRunner, e = localai.Open(aiStartupContext, localai.NativeInstallation{EnginePath: aiEngine.value, ModelPath: aiModel.value, ResponseProfile: aiResponseProfile.value})
		}
		if e != nil {
			return fmt.Errorf("localai_startup_unavailable")
		}
		defer aiRunner.Close(context.Background())
		if aiStartupContext.Err() != nil {
			return fmt.Errorf("localai_startup_unavailable")
		}
	}
	path, e := filepath.Abs(*data)
	if e != nil {
		return e
	}
	if e = os.MkdirAll(path, 0700); e != nil {
		return e
	}
	if info, e := os.Lstat(path); e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("data directory must be owned and private (0700), without a symlink")
	}
	var oidcCredentials *core.OIDCCredentials
	if *oidcSecrets != "" {
		oidcCredentials, e = core.LoadOIDCCredentials(*oidcSecrets)
		if e != nil {
			return fmt.Errorf("oidc_credentials_unavailable")
		}
		defer oidcCredentials.Close()
	}
	var dockerManager *dockermanager.Manager
	if dockerRequested {
		dockerManager, e = core.OpenDockerManager(*dockerInput)
		if e != nil {
			return fmt.Errorf("docker_startup_unavailable")
		}
		defer dockerManager.Close(context.Background())
	}
	// Bind before restoring service listeners: saved services cannot steal the management port.
	l, e := net.Listen("tcp4", bind)
	if e != nil {
		return e
	}
	defer l.Close()
	if admission != nil {
		l = &managementListener{Listener: l, allow: admission}
	}
	if managementTLS != nil {
		l = tls.NewListener(l, managementTLS.TLSConfig())
	}
	// A container that still holds its setup code has no owner to serve yet.
	if *containerBind != "" && managementTLS != nil {
		pending, err := firstRunPending(path, *policyPath)
		if err != nil {
			return err
		}
		if pending {
			assets, err := fs.Sub(web.Assets, "dist")
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return serveFirstRun(ctx, l, path, *policyPath, containerStoragePath, *managementOrigin, assets, log.Printf)
		}
	}
	if dns01RenewalRequested && !mcpNativeLoopback(*listen, l.Addr().String(), *containerBind, *managementNetwork) {
		return fmt.Errorf("dns01_renewal_requires_enrolled_https")
	}
	g, e := openGatewayWithPolicyCheck(filepath.Join(path, "state.json"), *policyPath, func(mode string) error {
		if dns01RenewalRequested && mode != "local-account" {
			return fmt.Errorf("dns01_renewal_requires_enrolled_https")
		}
		if acmeNativeRecoveryRequested && mode != "local-account" {
			return fmt.Errorf("acme_native_recovery_requires_enrolled_https")
		}
		if cloudflareRequested && mode != "local-account" {
			return fmt.Errorf("cloudflare_dns_owner_required")
		}
		if aiRequested && mode != "local-account" {
			return fmt.Errorf("localai_owner_required")
		}
		if dockerRequested && mode != "local-account" {
			return fmt.Errorf("docker_owner_required")
		}
		return deviceAuthorizationAccountAdmission(*deviceAuthorization, mode)
	}, managementPolicy{localAI: aiRunner, dockerManager: dockerManager, oidcCredentials: oidcCredentials, address: *listen, network: *managementNetwork, privateBlocked: *containerBind != "" && admission == nil})
	if e != nil {
		return e
	}
	defer g.Close()
	removeLegacyCredential(path)
	// The machine's holder resets passwords through this socket while the
	// service runs; whoever can reach it is on the machine, which is the only
	// proof a local reset needs.
	custody, e := adminsocket.Listen(path, func(username, password string) (string, error) {
		member, e := g.ResetAccountPasswordByCustody(username, password)
		if e != nil {
			return "", e
		}
		return member.Username, nil
	})
	if e != nil {
		return e
	}
	defer custody.Close()
	var acmeWatch *core.NativeACMERenewalWatch
	var acmeAuto *core.NativeAutoACMERenewal
	if acmeNativeRecoveryRequested {
		if !mcpNativeLoopback(*listen, l.Addr().String(), *containerBind, *managementNetwork) {
			return fmt.Errorf("acme_native_recovery_requires_enrolled_https")
		}
		restoreContext, done := context.WithTimeout(aiStartupContext, 4*time.Second)
		var recovered *core.ManagementTLS
		var applied bool
		var recoveryErr, startupErr error
		if acmeAutoRequested {
			acmeAuto, startupErr = core.PinNativeAutoACMERenewal(acmeStartup.recovery, acmeStartup.http01)
			if startupErr == nil {
				recovered, applied, recoveryErr, startupErr = acmeAuto.Load(restoreContext, *managementTLSInput, *managementOrigin)
			}
			if recoveryErr == core.ErrNativeACMEApprovalChanged {
				if recovered != nil {
					recovered.Close()
				}
				startupErr = recoveryErr
			}
			if recoveryErr == nil && !acmeAuto.IsRolling() {
				acmeAuto = nil
			}
		} else if acmeStartup.watch {
			acmeWatch, startupErr = core.PinNativeACMERenewalWatch(acmeStartup.recovery)
			if startupErr == nil {
				recovered, applied, recoveryErr, startupErr = acmeWatch.Load(restoreContext, *managementTLSInput, *managementOrigin)
			}
			if recoveryErr == core.ErrNativeACMEApprovalChanged {
				if recovered != nil {
					recovered.Close()
				}
				startupErr = recoveryErr
			}
			if recoveryErr == nil {
				// The sealed result is already live; do not poll needlessly.
				acmeWatch = nil
			}
		} else {
			recovered, applied, recoveryErr, startupErr = core.LoadNativeManagementTLSWithRecovery(restoreContext, *managementTLSInput, *managementOrigin, acmeStartup.recovery)
		}
		done()
		if recoveryErr != nil {
			log.Print("Native ACME recovery was not confirmed; no new order was attempted.")
		}
		if startupErr != nil {
			return startupErr
		}
		managementTLS = recovered
		defer managementTLS.Close()
		l = tls.NewListener(l, managementTLS.TLSConfig())
		if applied {
			log.Print("Recovered one already issued management certificate from the sealed ACME journal.")
		}
	}
	installPreparedCloudInference(g, cloudProvider)
	if cloudflareRequested {
		credentials, err := core.LoadCloudflareDNSCredentials(cloudflareInput.value)
		if err != nil {
			return fmt.Errorf("cloudflare_dns_credentials_unavailable")
		}
		// Gateway first denies/cancels and joins its activity; only then release custody.
		defer func() { g.Close(); credentials.Close() }()
		if err := g.ConfigureCloudflareDNS(credentials); err != nil {
			return fmt.Errorf("cloudflare_dns_startup_unavailable")
		}
	}
	if terminalRequested {
		manager, err := core.LoadTerminalManager(*terminalProfiles)
		if err != nil {
			return err
		}
		if err = g.ConfigureTerminal(manager); err != nil {
			manager.Close()
			return err
		}
	}
	if cloudflaredRequested {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		cleanup, err := configureCloudflaredStartup(ctx, g, *cloudflaredBinary, *cloudflaredCredential, *cloudflaredCA)
		cancel()
		if err != nil {
			return err
		}
		defer func() { g.Close(); cleanup() }()
	}
	startupContext, startupCancel := context.WithTimeout(context.Background(), 15*time.Second)
	e = configureRcloneStartup(startupContext, g, *rcloneBinary, *rcloneSHA, *rcloneProvenance)
	startupCancel()
	if e != nil {
		return e
	}
	if e = configurePasskeyStartup(g, *passkeyOrigin, *passkeyRPID); e != nil {
		return e
	}
	if e = configureDeviceAuthorizationStartup(g, *deviceAuthorization); e != nil {
		return e
	}
	assets, e := fs.Sub(web.Assets, "dist")
	if e != nil {
		return e
	}
	var h *server.Server
	effectiveOrigin := "http://" + authority
	if managementTLS != nil {
		effectiveOrigin = *managementOrigin
		h, e = server.NewWithOrigin(g, effectiveOrigin, assets)
		if e != nil {
			return e
		}
	} else {
		h = server.New(g, authority, assets)
	}
	consoleDist, e := console.Dist()
	if e != nil {
		return e
	}
	if e = h.MountConsole(consoleDist); e != nil {
		return e
	}
	if *managementTLSReload && managementTLS != nil {
		g.ConfigureManagedTLSReceiver(*data, managementTLS)
	} else if containerTLSReceiver && admission != nil && managementTLS != nil && g.AuthenticationMode() == "local-account" {
		g.ConfigureManagedContainerTLSReceiver(*data, managementTLS, *managementNetwork)
	}
	if *oneDriveCreateProfile != "" && *oneDriveProfile == "" {
		return fmt.Errorf("onedrive_create_requires_read_profile")
	}
	if *oneDriveProfile != "" {
		if managementTLS == nil || *containerBind != "" || *managementNetwork != "" {
			return fmt.Errorf("onedrive_requires_native_enrolled_https")
		}
		connection, e := core.LoadOneDriveProfile(*oneDriveProfile, *data, effectiveOrigin)
		if e != nil {
			return e
		}
		if e = h.ConfigureOneDrive(connection); e != nil {
			return e
		}
		if *oneDriveCreateProfile != "" {
			create, e := core.LoadOneDriveCreateProfile(connection, *oneDriveCreateProfile, *data, effectiveOrigin)
			if e != nil {
				return e
			}
			if e = h.ConfigureOneDriveUpload(create); e != nil {
				return e
			}
		}
	}
	if davCredentialDirectory != nil && (davRegistry != nil || davOfflineRegistry != nil) {
		if err := h.ConfigureDAVCredentialDirectory(davCredentialDirectory); err != nil {
			return err
		}
	}
	if davOfflineRegistry != nil {
		if err := h.ConfigureRegisteredDAVFiles(davOfflineRegistry, davEndpoint, davCA, davCredentials, davPrivateLAN, davPrivateIP); err != nil {
			return err
		}
	} else if davEndpoint != "" {
		if err := h.ConfigureDAVFiles(davEndpoint, davCA, davCredentials, davPrivateLAN, davPrivateIP); err != nil {
			return err
		}
	}
	if davWriterRequested {
		if err := h.ConfigureDAVMkdir(davWriterRegistry, *data, *davFilesWriter); err != nil {
			return err
		}
	}
	if davCreateRequested {
		if err := h.ConfigureDAVCreate(davWriterRegistry, *data, *davFilesCreate); err != nil {
			return err
		}
	}
	if davRenameRequested {
		if err := h.ConfigureDAVRename(davWriterRegistry, *data, *davFilesRename); err != nil {
			return err
		}
	}
	if davDeleteRequested {
		if err := h.ConfigureDAVDelete(davWriterRegistry, *data, *davFilesDelete, *davFilesRecovery); err != nil {
			return err
		}
	}
	if davRegistry != nil {
		if err := h.ConfigureDAVRegistry(davRegistry); err != nil {
			return err
		}
	}
	if davSyncRequested {
		if err := h.ConfigureDAVSync(davRegistry, *data, *davFilesCredentialDir, *davFilesSyncWriter); err != nil {
			return err
		}
	}
	if mcpExternalRequested {
		if !mcpNativeLoopback(*listen, l.Addr().String(), *containerBind, *managementNetwork) || !outsideMCPManagementData(*mcpExternalInput, *data) {
			return fmt.Errorf("mcp_external_configuration")
		}
		if e := h.ConfigureExternalMCP(*mcpExternalInput, *mcpExternalTool); e != nil {
			return e
		}
	}
	if *alipanReadProfile != "" || *alipanWriteProfile != "" {
		if managementTLS == nil || !mcpNativeLoopback(*listen, l.Addr().String(), *containerBind, *managementNetwork) {
			return fmt.Errorf("alipan profile requires native loopback HTTPS")
		}
		if *alipanWriteProfile != "" {
			e = h.ConfigureAlipanOwnedWriteProfile(*alipanWriteProfile, *data)
		} else {
			e = h.ConfigureAlipanOwnedReadProfile(*alipanReadProfile, *data)
		}
		if e != nil {
			return fmt.Errorf("alipan profile could not be enabled")
		}
	}

	if e = configureRegionalStorageStartup(h, managementTLS != nil && mcpNativeLoopback(*listen, l.Addr().String(), *containerBind, *managementNetwork), googleComposeUploadAdmission(*listen, *containerBind, *managementNetwork, *managementOrigin, *managementTLSInput, managementTLS != nil), *data, *baiduProfile, *baiduRelay, *baiduManualPin, *baiduComposeSync); e != nil {
		return e
	}
	if managed != nil {
		if managementTLS == nil || !mcpNativeLoopback(*listen, l.Addr().String(), *containerBind, *managementNetwork) ||
			h.ConfigureRegionalManagedBaiduReadonly(*managed) != nil {
			return fmt.Errorf("baidu_managed_start_refused")
		}
	}
	h.ConfigureMCPNativeLocal(mcpNativeAvailable(*listen, l.Addr().String(), *containerBind, *managementNetwork, managementTLS != nil))
	h.ConfigureMCPNativeOwnerOff(mcpNativeLoopback(*listen, l.Addr().String(), *containerBind, *managementNetwork))
	httpServer := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	ctx, stop := signal.NotifyContext(aiStartupContext, os.Interrupt, syscall.SIGTERM)
	defer stop()
	// An optional first authorisation lane, never needed to run Happy.
	if containerTLSReceiver && admission != nil && managementTLS != nil && *baiduProfile == "" && *baiduRelay == "" && managed == nil {
		if closeEnrollment, err := h.ConfigureBaiduContainerEnrollment(ctx); err == nil {
			defer closeEnrollment()
		}
	}
	if containerTLSReceiver && admission != nil && managementTLS != nil && g.AuthenticationMode() == "local-account" {
		if network, ok := core.PrivateNetworkPrefix(*managementNetwork); ok {
			g.ConfigureComposePairRenewal(ctx, path, network)
			if g.ConfigureFrontendManualCustody() {
				go g.WatchFrontendFileSources(ctx)
			}
		}
	}
	if acmeStartup.frontend != "" {
		if g.AuthenticationMode() != "local-account" || !mcpNativeLoopback(*listen, l.Addr().String(), *containerBind, *managementNetwork) {
			return fmt.Errorf("frontend_acme_native_required")
		}
		if e = g.ConfigureNativeFrontendACME(ctx, acmeStartup.frontend); e != nil {
			return e
		}
		g.ConfigureManagedTLSSender(*data)
	}
	if smbSetupRequested {
		if managementTLS == nil || g.AuthenticationMode() != "local-account" || admission != nil ||
			!mcpNativeLoopback(*listen, l.Addr().String(), *containerBind, *managementNetwork) {
			return fmt.Errorf("smb_setup_unavailable")
		}
		_, port, _ := net.SplitHostPort(*listen)
		var closeSetup func()
		var err error
		if *smbSavedStart {
			prepared := smbSaved
			smbSaved = nil // the start-only runtime owns this lease now
			closeSetup, err = configureNativeSMBSavedStart(ctx, h, g, prepared)
		} else {
			closeSetup, err = configureNativeSMBSetup(h, g, smbSetupProfile.value, smbSetupPin.value, smbSetupMediaPin.value, *data, port)
		}
		if err != nil {
			return err
		}
		defer closeSetup()
	}
	if smbNativeRequested {
		if managementTLS == nil || g.AuthenticationMode() != "local-account" || !mcpNativeLoopback(*listen, l.Addr().String(), *containerBind, *managementNetwork) {
			return fmt.Errorf("smb_native_requires_enrolled_https")
		}
		share, err := startManagedNativeSMB(ctx, smbProfile, smbStartup)
		if err != nil {
			return err
		}
		defer share.Close()
		if err = h.ConfigureNativeSMBStatus(share.Status); err != nil {
			return err
		}
		if err = h.ConfigureNativeSMBRetirement(share.retireLocalAccount, share.observeRetirement); err != nil {
			return err
		}
		if err = h.ConfigureNativeSMBDataFreeze(share.freezeAccountData, share.observeDataFreeze); err != nil {
			return err
		}
		if share.retireAfterPause != nil {
			if err = h.ConfigureNativeSMBAfterPause(share.retireAfterPause); err != nil {
				return err
			}
		}
	}

	closeOwnerSTCP, stcpErr := configureOwnerSTCP(ctx, h, *data, managementTLS != nil && g.AuthenticationMode() == "local-account" && admission == nil && !identityRequested && !dockerContainerRequested && mcpNativeLoopback(*listen, l.Addr().String(), *containerBind, *managementNetwork))
	if stcpErr != nil {
		return stcpErr
	}
	defer closeOwnerSTCP()

	if ordinaryFRPRequested && (managementTLS == nil || g.AuthenticationMode() != "local-account" || admission != nil || !mcpNativeLoopback(*listen, l.Addr().String(), *containerBind, *managementNetwork)) {
		return fmt.Errorf("frp_ordinary_requires_linux_owner_https")
	}
	if managementTLS != nil && g.AuthenticationMode() == "local-account" &&
		(admission != nil || mcpNativeLoopback(*listen, l.Addr().String(), *containerBind, *managementNetwork)) {
		_, textPort, _ := net.SplitHostPort(l.Addr().String())
		port, _ := strconv.Atoi(textPort)
		named := frpNamedStartupOptions{enabled: admission == nil && mcpNativeLoopback(*listen, l.Addr().String(), *containerBind, *managementNetwork)}
		if smbListenerPort != 0 {
			named.reserved = append(named.reserved, smbListenerPort)
		}
		if frpNativeRequested {
			named.reserved = append(named.reserved, frpNativeProfile.ControlPort, frpNativeProfile.RelayPort, frpNativeProfile.TargetPort)
		}
		if acmeAutoRequested {
			_, raw, _ := net.SplitHostPort(acmeStartup.http01)
			if p, e := strconv.Atoi(raw); e == nil {
				named.reserveHTTP01(p)
			}
		}
		if ordinaryFRPRequested {
			reserved := append([]int{port}, named.reserved...)
			closeOrdinary, ports, e := configureBoundOrdinaryFRPTCP(ctx, h, *data, *ordinaryFRPProfile, reserved, ordinaryHostGrant)
			if e != nil {
				return e
			}
			defer closeOrdinary()
			named.ordinary = ports
			named.reserved = append(named.reserved, ports...)
		}
		closeVisitor := configureManagedFRPVisitor(ctx, h, *data, port, named)
		defer closeVisitor()
	}
	if *frpPeerStatusDir != "" {
		if runtime.GOOS != "linux" || identityRequested || flag.NArg() != 0 || dockerContainerRequested || managementTLS == nil ||
			g.AuthenticationMode() != "local-account" || !mcpNativeLoopback(*listen, l.Addr().String(), *containerBind, *managementNetwork) {
			return fmt.Errorf("frp_peer_status_requires_enrolled_https")
		}
		root, e := core.OpenFRPPeerStatusRoot(*frpPeerStatusDir)
		if e != nil {
			return e
		}
		defer root.Close()
		if e = h.ConfigureFRPPeerStatus(func() core.FRPPeerStatus { return core.ReadFRPPeerStatus(root, time.Now()) }); e != nil {
			return e
		}
	}
	if frpNativeRequested {
		if managementTLS == nil || g.AuthenticationMode() != "local-account" || !mcpNativeLoopback(*listen, l.Addr().String(), *containerBind, *managementNetwork) {
			return fmt.Errorf("frp_native_local_requires_enrolled_https")
		}
		peer, e := startManagedFRPLocal(ctx, frpNativeProfile)
		if e != nil {
			return e
		}
		defer peer.Close()
		if e = h.ConfigureNativeFRPLocalStatus(peer.Status); e != nil {
			return e
		}
	}
	if dns01Renewal != nil {
		done := make(chan struct{})
		go func() {
			defer close(done)
			changed, err := dns01Renewal.Run(ctx, managementTLS)
			switch {
			case err != nil && ctx.Err() == nil:
				log.Print("DNS-01 renewal stopped without confirmed activation; no automatic retry.")
			case changed:
				log.Print("Renewed and activated the management HTTPS certificate using DNS-01.")
			}
		}()
		defer func() { stop(); <-done }()
	}
	if acmeAuto != nil {
		done := make(chan struct{})
		go func() {
			defer close(done)
			changed, err := acmeAuto.Run(ctx, managementTLS)
			if notice := nativeAutoACMERenewalNotice(changed, err, ctx.Err() != nil); notice != "" {
				log.Print(notice)
			}
		}()
		defer func() { stop(); <-done }()
	}
	if acmeWatch != nil {
		done := make(chan struct{})
		go func() {
			defer close(done)
			watchNativeACMERenewal(ctx, acmeWatch, managementTLS)
		}()
		defer func() { stop(); <-done }()
	}
	if *managementTLSReload {
		done := make(chan struct{})
		go func() {
			defer close(done)
			watchManagementTLS(ctx, managementTLS, *managementOrigin, *managementTLSInput, tlsRotation)
		}()
		defer func() { stop(); <-done }()
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		httpServer.Shutdown(shutdown)
	}()
	if g.AuthenticationMode() == "setup" {
		log.Printf("Happy / 大喜: %s — open this address to create the first administrator", effectiveOrigin)
	} else {
		log.Printf("Happy / 大喜: %s — sign-in ready", effectiveOrigin)
	}
	e = httpServer.Serve(l)
	drain, cancelDrain := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelDrain()
	if err := h.DrainStorageSchedules(drain); err != nil {
		return fmt.Errorf("storage_schedule_shutdown_incomplete: %w", err)
	}
	if e == http.ErrServerClosed {
		return nil
	}
	return e
}
func main() {
	if e := run(); e != nil {
		log.Fatal(e)
	}
}
