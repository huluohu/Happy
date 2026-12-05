package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/davsource"
)

const davSourceDeleteCommand = "dav-source-delete"

var errDAVSourceDeleteUsage = errors.New("dav_source_delete_usage")

func runDAVSourceDelete(ctx context.Context, args []string, output io.Writer) error {
	fs := flag.NewFlagSet(davSourceDeleteCommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var selection davSourceCLISelection
	selection.bind(fs)
	folder := fs.String("folder", "", "")
	name := fs.String("file", "", "")
	digest := fs.String("sha256", "", "")
	match := fs.String("if-match", "", "")
	backup := fs.String("backup", "", "")
	confirm := fs.Bool("delete-only", false, "")
	if fs.Parse(args) != nil || fs.NArg() != 0 || fs.NFlag() != 7+selection.optionalFlags()+davFolderFlag(fs) ||
		!*confirm || *name == "" || *backup == "" || !davsource.StrongETag(*match) ||
		len(*digest) != 64 || *digest != strings.ToLower(*digest) || selection.registeredData == "" || selection.sourceID == "" ||
		(selection.credentialPath == "" && selection.credentialDir == "") {
		return errDAVSourceDeleteUsage
	}
	decoded, err := hex.DecodeString(*digest)
	if err != nil {
		return davsource.ErrInput
	}
	expected := [32]byte(decoded)
	segments, err := davFolderSegments(fs, *folder)
	if err != nil {
		return err
	}
	endpoint, ca, privateLAN, privateIP, err := selection.resolve(errDAVSourceDeleteUsage)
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
	checkBackup := func() error { return core.VerifyNativeDAVDeleteBackup(*backup, expected) }
	if err = davsource.DeleteNativeFile(ctx, endpoint, segments, *name, ca, credential, expected, *match, checkBackup, privateLAN, privateIP); err != nil {
		return err
	}
	if _, err = fmt.Fprintf(output, "dav-source-file-deleted-and-absent %s\n", *digest); err != nil {
		return errors.New("dav_source_receipt_unavailable")
	}
	return nil
}
