package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"happy.local/happy/internal/core"
)

const tlsConfirmCommand = "tls-confirm"

var errTLSConfirmUsage = errors.New("tls_confirm_usage")

func runTLSConfirm(ctx context.Context, args []string, output io.Writer) error {
	fs := flag.NewFlagSet(tlsConfirmCommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	origin := fs.String("origin", "", "")
	input := fs.String("input", "", "")
	ca := fs.String("trust-ca", "", "")
	expected := fs.String("expect-leaf-sha256", "", "")
	if fs.Parse(args) != nil || fs.NArg() != 0 || fs.NFlag() != 3 ||
		*origin == "" || (*input == "") == (*ca == "") || *expected == "" {
		return errTLSConfirmUsage
	}
	var err error
	if *ca != "" {
		err = core.ConfirmLoopbackManagementTLSPublic(ctx, *origin, *ca, *expected)
	} else {
		err = core.ConfirmLoopbackManagementTLS(ctx, *origin, *input, *expected)
	}
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(output, "live-leaf-confirmed %s\n", *expected); err != nil {
		return errors.New("tls_confirm_receipt_unavailable")
	}
	return nil
}
