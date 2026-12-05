package main

import (
	"context"
	"errors"
	"happy.local/happy/web"
	"io/fs"
	"net"
	"os"
	"os/signal"
	"syscall"
)

// runFormalContainerCLI is an exclusive startup mode. No user-controlled binder,
// loopback override or native-only capability can be selected here.
func runFormalContainerCLI(args []string) error {
	profile, err := loadFormalContainerProfileArgs(args)
	if err != nil {
		return err
	}
	assets, err := fs.Sub(web.Assets, "dist")
	if err != nil {
		return errors.New("formal_container_assets_unavailable")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serveFormalContainer(ctx, profile, net.Listen, assets)
}
