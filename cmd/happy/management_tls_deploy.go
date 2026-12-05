package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"happy.local/happy/internal/core"
)

const tlsDeployCommand = "tls-deploy"

var errTLSDeployUsage = errors.New("tls_deploy_usage")

func runTLSDeploy(args []string, output io.Writer) error {
	fs := flag.NewFlagSet(tlsDeployCommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	origin := fs.String("origin", "", "")
	input := fs.String("input", "", "")
	candidate := fs.String("candidate", "", "")
	expected := fs.String("expect-leaf-sha256", "", "")
	if fs.Parse(args) != nil || fs.NArg() != 0 || fs.NFlag() != 4 ||
		*origin == "" || *input == "" || *candidate == "" || *expected == "" {
		return errTLSDeployUsage
	}
	fingerprint, err := core.StageManagementTLS(*origin, *input, *candidate, *expected)
	if err != nil {
		return err
	}
	if _, err = fmt.Fprintf(output, "staged-not-confirmed %s\n", fingerprint); err != nil {
		return errors.New("tls_deploy_receipt_unavailable")
	}
	return nil
}
