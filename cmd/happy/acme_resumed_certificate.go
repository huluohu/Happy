package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"

	"happy.local/happy/internal/core"
)

const acmeResumedCertificateCommand = "acme-resumed-certificate"

var errACMEResumedCertificateUsage = errors.New("acme_resumed_certificate_usage")

func runACMEResumedCertificate(ctx context.Context, args []string, out io.Writer) error {
	if ctx == nil || (len(args) != 2 && len(args) != 3) || args[0] != "--policy" || args[1] == "" || out == nil {
		return errACMEResumedCertificateUsage
	}
	if len(args) == 3 {
		if args[2] != "--stage-management" {
			return errACMEResumedCertificateUsage
		}
		fingerprint, err := core.StageNativeACMEResumedManagementCertificate(ctx, args[1])
		if err != nil {
			return err
		}
		if _, err = fmt.Fprintf(out, "staged-not-confirmed %s\n", fingerprint); err != nil {
			return errors.New("acme_resumed_stage_output")
		}
		return nil
	}
	result, err := core.FetchNativeACMEResumedCertificate(ctx, args[1])
	if err != nil {
		return err
	}
	var chain bytes.Buffer
	for _, der := range result.Chain {
		if pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: der}) != nil {
			return errors.New("acme_resumed_certificate_output")
		}
	}
	if ctx.Err() != nil || chain.Len() == 0 {
		return errors.New("acme_resumed_certificate_output")
	}
	if n, e := out.Write(chain.Bytes()); e != nil || n != chain.Len() {
		return errors.New("acme_resumed_certificate_output")
	}
	return nil
}
