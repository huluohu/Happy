package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"happy.local/happy/internal/davsource"
)

const davSourceMkdirCommand = "dav-source-mkdir"

var errDAVSourceMkdirUsage = errors.New("dav_source_mkdir_usage")

func runDAVSourceMkdir(ctx context.Context, args []string, output io.Writer) error {
	fs := flag.NewFlagSet(davSourceMkdirCommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var selection davSourceCLISelection
	selection.bind(fs)
	folder := fs.String("folder", "", "")
	name := fs.String("directory", "", "")
	confirm := fs.Bool("create-only", false, "")
	if fs.Parse(args) != nil || fs.NArg() != 0 || fs.NFlag() != 4+selection.optionalFlags()+davFolderFlag(fs) ||
		!*confirm || *name == "" || selection.registeredData == "" || selection.sourceID == "" ||
		(selection.credentialPath == "" && selection.credentialDir == "") {
		return errDAVSourceMkdirUsage
	}
	segments, err := davFolderSegments(fs, *folder)
	if err != nil {
		return err
	}
	endpoint, ca, privateLAN, privateIP, err := selection.resolve(errDAVSourceMkdirUsage)
	if err != nil {
		return err
	}
	credential, err := selection.credentials(endpoint, ca, privateLAN, privateIP)
	if err != nil {
		return err
	}
	if credential == nil {
		return davsource.ErrAccessDenied
	}
	if err = davsource.MakeNativeCollection(ctx, endpoint, segments, *name, ca, credential, privateLAN, privateIP); err != nil {
		return err
	}
	if _, err = fmt.Fprintln(output, "dav-source-directory-created-and-listed"); err != nil {
		return errors.New("dav_source_receipt_unavailable")
	}
	return nil
}
