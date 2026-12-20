package main

import (
	"errors"
	"flag"
	"io"
	"net"
	"path/filepath"
	"strconv"

	"happy.local/happy/internal/core"
)

// An unknown leading option fails parsing on earlier releases. A positional
// subcommand could instead fall through into service startup on an old binary.
const nativeTLSCheckFlag = "--native-management-tls-check-v1"

func inspectNativeManagementTLS(data string, out io.Writer) error {
	if err := runManagementTLSCheck([]string{"--data=" + data, "--listen=127.0.0.1:16666"}); err != nil {
		return err
	}
	const ok = "happy-native-management-tls-v1:verified\n"
	if n, err := io.WriteString(out, ok); err != nil || n != len(ok) {
		return errManagementTLSCustody
	}
	return nil
}

const managementTLSCheckCommand = "management-tls-check"

var errManagementTLSCustody = errors.New("management_tls_trust_invalid")

// Both files are fixed children of the accepted private state directory.
// Never interpret a client-supplied certificate path or contact a listener.
func managementTLSCustodyPaths(data, listen string) (string, string, string, error) {
	host, port, err := net.SplitHostPort(listen)
	number, parseErr := strconv.Atoi(port)
	if err != nil || parseErr != nil || host != "127.0.0.1" || strconv.Itoa(number) != port ||
		number < 1024 || number > 65535 || !filepath.IsAbs(data) || filepath.Clean(data) != data || data == "/" {
		return "", "", "", errManagementTLSCustody
	}
	return "https://" + listen, filepath.Join(data, "management-tls.json"), filepath.Join(data, "management-ca.pem"), nil
}

func runManagementTLSCheck(args []string) error {
	opts := flag.NewFlagSet(managementTLSCheckCommand, flag.ContinueOnError)
	opts.SetOutput(io.Discard)
	var data, listen localAIPathFlag
	opts.Var(&data, "data", "existing private service state directory")
	opts.Var(&listen, "listen", "fixed local IPv4 bind or localhost management address")
	if opts.Parse(args) != nil || opts.NArg() != 0 || data.count != 1 || listen.count != 1 {
		return errManagementTLSCustody
	}
	addr := listen.value
	host, port, _ := net.SplitHostPort(addr)
	if host == "localhost" && addr == net.JoinHostPort(host, port) {
		// The standard container checks its browser origin, not its bind.
		addr = net.JoinHostPort("127.0.0.1", port)
	}
	origin, bundle, ca, err := managementTLSCustodyPaths(data.value, addr)
	if err == nil && host == "localhost" {
		origin = "https://" + listen.value
	}
	if err != nil {
		return errManagementTLSCustody
	}
	profile, err := core.LoadManagementTLS(bundle, origin)
	if err != nil {
		return errManagementTLSCustody
	}
	defer profile.Close()
	if host == "localhost" {
		return checkContainerManagementTLS(profile, addr, origin, ca)
	}
	if profile.VerifyPrivateTrustCA(ca) != nil {
		return errManagementTLSCustody
	}
	return nil
}
