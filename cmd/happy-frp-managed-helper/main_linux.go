//go:build linux && happy_managed_stcp_helper

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"happy.local/happy/internal/frpingress"
)

func main() {
	if len(os.Args) != 2 || os.Args[1] != "serve-inherited-owner-v1" {
		fmt.Fprintln(os.Stderr, "managed FRP helper requires approved inherited control")
		os.Exit(2)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := frpingress.RunManagedFRPHelper(ctx); err != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, "managed FRP helper unavailable")
		os.Exit(1)
	}
}
