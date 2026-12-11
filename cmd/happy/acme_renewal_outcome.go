package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"happy.local/happy/internal/core"
)

const acmeRenewalOutcomeCommand = "acme-renewal-outcome"

var errACMERenewalOutcomeUsage = errors.New("acme_renewal_outcome_usage")

func runACMERenewalOutcome(parent context.Context, args []string, out io.Writer) error {
	var path string
	switch {
	case len(args) == 2 && args[0] == "--policy":
		path = args[1]
	case len(args) == 1 && strings.HasPrefix(args[0], "--policy="):
		path = strings.TrimPrefix(args[0], "--policy=")
	}
	if path == "" || parent == nil || out == nil {
		return errACMERenewalOutcomeUsage
	}
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	result, err := core.InspectNativeACMERenewalOutcome(ctx, path)
	if err != nil {
		return err
	}
	if json.NewEncoder(out).Encode(result) != nil {
		return errors.New("acme_renewal_outcome_output")
	}
	return nil
}

func nativeAutoACMERenewalNotice(changed bool, err error, canceled bool) string {
	if err != nil && !canceled {
		status := core.NativeAutoACMERenewalStatus(err)
		if changed {
			return "Activated an approved management HTTPS renewal. Later renewal progress could not be confirmed (" + status + "); no automatic retry."
		}
		return "Automatic management ACME renewal stopped without confirmed activation (" + status + "); no automatic retry."
	}
	if changed {
		return "Automatically renewed and activated the management HTTPS certificate."
	}
	return ""
}
