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

const davSourceCreateCommand = "dav-source-create"

var errDAVSourceCreateUsage = errors.New("dav_source_create_usage")

func runDAVSourceCreate(ctx context.Context, args []string, input io.Reader, output io.Writer) error {
	fs := flag.NewFlagSet(davSourceCreateCommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var selection davSourceCLISelection
	selection.bind(fs)
	folder := fs.String("folder", "", "")
	file := fs.String("file", "", "")
	digest := fs.String("sha256", "", "")
	createOnly := fs.Bool("create-only", false, "")
	if fs.Parse(args) != nil || fs.NArg() != 0 || fs.NFlag() != 5+selection.optionalFlags()+davFolderFlag(fs) ||
		!*createOnly || *file == "" || len(*digest) != 64 || *digest != strings.ToLower(*digest) || selection.registeredData == "" ||
		selection.sourceID == "" || (selection.credentialPath == "" && selection.credentialDir == "") {
		return errDAVSourceCreateUsage
	}
	expected, err := hex.DecodeString(*digest)
	if err != nil {
		return davsource.ErrInput
	}
	segments, err := davFolderSegments(fs, *folder)
	if err != nil {
		return err
	}
	endpoint, ca, privateLAN, privateIP, err := selection.resolve(errDAVSourceCreateUsage)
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
	data, err := io.ReadAll(io.LimitReader(input, davsource.MaxNativeCreateBytes+1))
	if err != nil {
		return davsource.ErrInput
	}
	if len(data) > davsource.MaxNativeCreateBytes {
		return davsource.ErrSize
	}
	if err = davsource.CreateNativeFile(ctx, endpoint, segments, *file, ca, credential, data, [32]byte(expected), privateLAN, privateIP); err != nil {
		return err
	}
	if _, err = fmt.Fprintf(output, "dav-source-created-and-read-back %s\n", *digest); err != nil {
		return errors.New("dav_source_receipt_unavailable")
	}
	return nil
}
