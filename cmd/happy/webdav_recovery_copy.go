package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/webdavservice"
)

const webdavRecoveryCopyCommand = "webdav-recover-copy"

var errWebDAVRecoveryCopyUsage = errors.New("webdav_recover_copy_usage")

func runWebDAVRecoveryCopyCLI(parent context.Context, args []string, out io.Writer) error {
	if parent == nil || out == nil {
		return errWebDAVRecoveryCopyUsage
	}
	opts := map[string]string{}
	for _, arg := range args {
		k, v, ok := strings.Cut(arg, "=")
		if !ok || v == "" || opts[k] != "" {
			return errWebDAVRecoveryCopyUsage
		}
		switch k {
		case "--action", "--data", "--resource", "--output", "--approve":
		default:
			return errWebDAVRecoveryCopyUsage
		}
		opts[k] = v
	}
	if opts["--data"] == "" || opts["--resource"] == "" {
		return errWebDAVRecoveryCopyUsage
	}
	action, output, approve := opts["--action"], opts["--output"], opts["--approve"]
	switch action {
	case "inspect":
		if output != "" || approve != "" {
			return errWebDAVRecoveryCopyUsage
		}
	case "copy":
		if output == "" || !davSourceCatalogHex(approve, 32) {
			return errWebDAVRecoveryCopyUsage
		}
	default:
		return errWebDAVRecoveryCopyUsage
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Minute)
	defer cancel()
	report, e := core.RecoverNativeWebDAVCopy(ctx, opts["--data"], output, opts["--resource"], approve)
	if e != nil {
		return e
	}
	leaf, e := webdavservice.PrivateDirectoryName(opts["--resource"])
	if e != nil || ctx.Err() != nil {
		return errWebDAVRecoveryCopyUsage
	}
	return json.NewEncoder(out).Encode(struct {
		Action    string `json:"action"`
		Directory string `json:"directory"`
		webdavservice.CommittedCopyReview
	}{action, leaf, report})
}
