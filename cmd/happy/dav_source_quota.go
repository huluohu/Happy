package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"

	"happy.local/happy/internal/davsource"
)

const davSourceQuotaCommand = "dav-source-quota"

var errDAVSourceQuotaUsage = errors.New("dav_source_usage")

func runDAVSourceQuota(ctx context.Context, args []string, output io.Writer) error {
	fs := flag.NewFlagSet(davSourceQuotaCommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var selection davSourceCLISelection
	selection.bind(fs)
	folder := fs.String("folder", "", "")
	if fs.Parse(args) != nil || fs.NArg() != 0 || fs.NFlag() != 2+selection.optionalFlags()+davFolderFlag(fs) {
		return errDAVSourceQuotaUsage
	}
	segments, err := davFolderSegments(fs, *folder)
	if err != nil {
		return err
	}
	endpoint, cert, privateLAN, privateIP, err := selection.resolve(errDAVSourceQuotaUsage)
	if err != nil {
		return err
	}
	credential, err := selection.credentials(endpoint, cert, privateLAN, privateIP)
	if err != nil {
		return err
	}
	info, err := davsource.ReadNativeQuota(ctx, endpoint, segments, cert, credential, privateLAN, privateIP)
	if err != nil {
		return err
	}
	if json.NewEncoder(output).Encode(info) != nil {
		return errors.New("dav_source_receipt_unavailable")
	}
	return nil
}
