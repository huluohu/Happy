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
	opts.Var(&listen, "listen", "fixed IPv4 loopback management address")
	if opts.Parse(args) != nil || opts.NArg() != 0 || data.count != 1 || listen.count != 1 {
		return errManagementTLSCustody
	}
	origin, bundle, ca, err := managementTLSCustodyPaths(data.value, listen.value)
	if err != nil {
		return errManagementTLSCustody
	}
	profile, err := core.LoadManagementTLS(bundle, origin)
	if err != nil {
		return errManagementTLSCustody
	}
	defer profile.Close()
	if profile.VerifyPrivateTrustCA(ca) != nil {
		return errManagementTLSCustody
	}
	return nil
}
