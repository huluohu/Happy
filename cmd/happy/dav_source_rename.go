package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"happy.local/happy/internal/davsource"
)

const davSourceRenameCommand = "dav-source-rename"

var errDAVSourceRenameUsage = errors.New("dav_source_rename_usage")

func runDAVSourceRename(ctx context.Context, args []string, output io.Writer) error {
	fs := flag.NewFlagSet(davSourceRenameCommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var selection davSourceCLISelection
	selection.bind(fs)
	folder := fs.String("folder", "", "")
	toFolder := fs.String("to-folder", "", "")
	from := fs.String("from", "", "")
	to := fs.String("to", "", "")
	digest := fs.String("sha256", "", "")
	match := fs.String("if-match", "", "")
	confirm := fs.Bool("rename-only", false, "")
	parseErr := fs.Parse(args)
	destinationFlag := 0
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "to-folder" {
			destinationFlag = 1
		}
	})
	if parseErr != nil || fs.NArg() != 0 || fs.NFlag() != 7+selection.optionalFlags()+davFolderFlag(fs)+destinationFlag ||
		!*confirm || *from == "" || *to == "" || !davsource.StrongETag(*match) || len(*digest) != 64 || *digest != strings.ToLower(*digest) ||
		selection.registeredData == "" || selection.sourceID == "" || (selection.credentialPath == "" && selection.credentialDir == "") {
		return errDAVSourceRenameUsage
	}
	expected, err := hex.DecodeString(*digest)
	if err != nil {
		return davsource.ErrInput
	}
	segments, err := davFolderSegments(fs, *folder)
	if err != nil {
		return err
	}
	destination := segments
	if destinationFlag == 1 {
		switch {
		case *toFolder == "/":
			destination = []string{}
		case *toFolder == "" || len(*toFolder) > 2048:
			return davsource.ErrInput
		default:
			destination = strings.Split(*toFolder, "/")
		}
	}
	endpoint, ca, privateLAN, privateIP, err := selection.resolve(errDAVSourceRenameUsage)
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
	if err = davsource.MoveNativeFile(ctx, endpoint, segments, destination, *from, *to, ca, credential, [32]byte(expected), *match, nil, privateLAN, privateIP); err != nil {
		return err
	}
	if _, err = fmt.Fprintf(output, "dav-source-renamed-and-read-back %s\n", *digest); err != nil {
		return errors.New("dav_source_receipt_unavailable")
	}
	return nil
}
