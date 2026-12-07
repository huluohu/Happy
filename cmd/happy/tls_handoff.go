package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"happy.local/happy/internal/core"
)

const tlsHandoffCommand = "tls-handoff"

var errTLSHandoffUsage = errors.New("tls_handoff_usage")

func runTLSHandoff(ctx context.Context, args []string, out io.Writer) error {
	if len(args) < 2 {
		return errTLSHandoffUsage
	}
	f := flag.NewFlagSet(tlsHandoffCommand, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	profile := f.String("profile", "", "")
	candidate := f.String("candidate", "", "")
	confirm := f.Bool("confirm", false, "")
	if f.Parse(args[1:]) != nil || f.NArg() != 0 || *profile == "" {
		return errTLSHandoffUsage
	}
	switch args[0] {
	case "receive":
		if f.NFlag() != 1 {
			return errTLSHandoffUsage
		}
		return core.ServeTLSHandoff(ctx, *profile)
	case "send", "status":
		send := args[0] == "send"
		if send && (f.NFlag() != 3 || !*confirm || *candidate == "") || !send && f.NFlag() != 1 {
			return errTLSHandoffUsage
		}
		phase, leaf, e := core.ClientTLSHandoff(ctx, *profile, *candidate, send)
		if e != nil {
			return e
		}
		if _, e = fmt.Fprintln(out, phase, leaf); e != nil {
			return errors.New("tls_handoff_output_unconfirmed")
		}
		return nil
	}
	return errTLSHandoffUsage
}
