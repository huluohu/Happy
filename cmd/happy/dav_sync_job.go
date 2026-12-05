package main

import (
	"context"
	"errors"
	"io"
	"strings"

	"happy.local/happy/internal/core"
)

const davSyncJobCommand = "dav-source-sync-job"

var errDAVSyncJobUsage = errors.New("dav_sync_job_usage")

func runDAVSyncJobCLI(ctx context.Context, args []string, out io.Writer) error {
	opts := make(map[string]string, len(args))
	for _, arg := range args {
		k, v, ok := strings.Cut(arg, "=")
		if !ok || v == "" || opts[k] != "" {
			return errDAVSyncJobUsage
		}
		switch k {
		case "--action", "--data", "--listen", "--job", "--reader-dir", "--writer-dir", "--journal-dir", "--approve":
		default:
			return errDAVSyncJobUsage
		}
		opts[k] = v
	}
	for _, required := range []string{"--action", "--data", "--listen", "--job", "--reader-dir", "--writer-dir", "--journal-dir"} {
		if opts[required] == "" {
			return errDAVSyncJobUsage
		}
	}
	action := opts["--action"]
	switch action {
	case "inspect", "status":
		if opts["--approve"] != "" {
			return errDAVSyncJobUsage
		}
	case "arm", "tick", "watch", "pause", "resume":
		if !davSourceCatalogHex(opts["--approve"], 32) {
			return errDAVSyncJobUsage
		}
	default:
		return errDAVSyncJobUsage
	}
	port, err := davNativeManagementPort(opts["--listen"])
	if err != nil {
		return err
	}
	return core.NativeDAVSyncJob(ctx, action, opts["--data"], port, opts["--job"], opts["--reader-dir"],
		opts["--writer-dir"], opts["--journal-dir"], opts["--approve"], out)
}
