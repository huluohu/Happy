package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"happy.local/happy/internal/core"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

type acmePrepareFlag struct {
	value string
	count int
}

func (f *acmePrepareFlag) String() string         { return f.value }
func (f *acmePrepareFlag) Set(value string) error { f.value = value; f.count++; return nil }

// Go's flag parser stops at the first positional token. Recognize only this
// reserved exact flag spelling in raw argv so a trailing native request can
// never fall through to ordinary server startup (including after --).
func acmePrepareRequested(args []string) bool {
	for _, arg := range args {
		if arg == "-acme-prepare-input" || arg == "--acme-prepare-input" || strings.HasPrefix(arg, "-acme-prepare-input=") || strings.HasPrefix(arg, "--acme-prepare-input=") {
			return true
		}
	}
	return false
}
func admitACMEPrepare(fs *flag.FlagSet, f *acmePrepareFlag) error {
	conflict := f.count != 1 || fs.NArg() != 0
	fs.Visit(func(other *flag.Flag) {
		if other.Name != "acme-prepare-input" {
			conflict = true
		}
	})
	if conflict {
		return errors.New("acme_prepare_conflict")
	}
	if f.value == "" {
		return errors.New("acme_prepare_input_required")
	}
	return nil
}
func executeACMEPrepare(ctx context.Context, input string, output io.Writer, confirm func(context.Context, core.ACMENativePreparePlan) bool) error {
	var outputError error
	result, e := core.PrepareACMEKeyOnly(ctx, input, func(p core.ACMENativePreparePlan) bool {
		outputError = json.NewEncoder(output).Encode(struct {
			Plan   core.ACMENativePreparePlan `json:"plan"`
			Notice string                     `json:"notice"`
		}{p, "key-only; uninstalled material; no issuance or account authorization"})
		return outputError == nil && confirm != nil && confirm(ctx, p) && ctx.Err() == nil
	})
	if outputError != nil {
		return errors.New("acme_prepare_review_output_failed")
	}
	if result.State != "" {
		if json.NewEncoder(output).Encode(struct {
			Result core.ACMENativePrepareResult `json:"result"`
		}{result}) != nil {
			return errors.New("outcome_unknown")
		}
	}
	// Native errors are codes, never raw host paths or private input contents.
	if e != nil {
		switch e.Error() {
		case "acme_native_cancelled", "acme_cancelled":
			return errors.New("acme_prepare_cancelled")
		case "acme_native_incomplete":
			return errors.New("acme_prepare_incomplete")
		default:
			return errors.New("acme_prepare_failed")
		}
	}
	return nil
}
func acmePrepareWithTerminal(ctx context.Context, input string, output io.Writer, open func() (*os.File, error)) error {
	terminal, e := open()
	if e != nil {
		return errors.New("local_terminal_required")
	}
	defer terminal.Close()
	info, e := terminal.Stat()
	if e != nil || info.Mode()&os.ModeCharDevice == 0 {
		return errors.New("local_terminal_required")
	}
	return executeACMEPrepare(ctx, input, output, func(ctx context.Context, p core.ACMENativePreparePlan) bool {
		if _, e := fmt.Fprintf(terminal, "Prepare key-only, UNINSTALLED ACME material. This does not authorize installation or issuance. Installation: %s; config SHA256: %s. Type the exact plan ID to confirm; any other line cancels: %s\n", p.Installation, p.ConfigHash, p.ID); e != nil {
			return false
		}
		deadline := time.Now().Add(2 * time.Minute)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		return readLocalTerminalID(ctx, terminal, p.ID, deadline)
	})
}
func runACMEPrepare(input string, output io.Writer) error {
	signalCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(signalCtx, 2*time.Minute)
	defer cancel()
	return acmePrepareWithTerminal(ctx, input, output, openLocalTerminal)
}
