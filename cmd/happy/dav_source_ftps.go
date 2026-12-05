package main

import (
	"context"
	"errors"
	"io"
	"strings"

	"happy.local/happy/internal/core"
)

const davSourceFTPSCommand = "dav-source-ftps"

var errDAVSourceFTPSUsage = errors.New("dav_ftps_usage")

func runDAVSourceFTPS(ctx context.Context, args []string, out io.Writer) error {
	values := map[string]string{}
	for _, raw := range args {
		k, v, ok := strings.Cut(raw, "=")
		if !ok || v == "" || values[k] != "" {
			return errDAVSourceFTPSUsage
		}
		switch k {
		case "--action", "--data", "--listen", "--profile", "--reader-dir", "--account", "--tls", "--approve":
		default:
			return errDAVSourceFTPSUsage
		}
		values[k] = v
	}
	for _, key := range []string{"--action", "--data", "--listen", "--profile", "--reader-dir", "--account", "--tls"} {
		if values[key] == "" {
			return errDAVSourceFTPSUsage
		}
	}
	action, approved := values["--action"], values["--approve"]
	if action != "inspect" && action != "serve" || action == "inspect" && approved != "" || action == "serve" && !davSourceCatalogHex(approved, 32) {
		return errDAVSourceFTPSUsage
	}
	port, err := davNativeManagementPort(values["--listen"])
	if err != nil {
		return err
	}
	return core.NativeDAVFTPS(ctx, action, values["--data"], port, values["--profile"], values["--reader-dir"], values["--account"], values["--tls"], approved, out)
}
