package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"happy.local/happy/internal/core"
)

const nativeSiteACMECommand = "site-acme"

func runNativeSiteACME(args []string) error {
	if len(args) != 2 || args[0] != "--profile" {
		return fmt.Errorf("site_acme_expected_profile")
	}
	f := flag.NewFlagSet(nativeSiteACMECommand, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	p := f.String("profile", "", "owner-private native website HTTPS and renewal profile")
	if f.Parse(args) != nil || *p == "" || f.NArg() != 0 {
		return fmt.Errorf("site_acme_expected_profile")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return core.RunNativeSiteACME(ctx, *p)
}
