package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"happy.local/happy/internal/buildstamp"
	"io"
)

func runVersion(args []string, out io.Writer) error {
	asJSON := len(args) == 1 && args[0] == "--json"
	if len(args) != 0 && !asJSON {
		return errors.New("usage: happy version [--json]")
	}
	version := buildstamp.Current()
	if asJSON {
		return json.NewEncoder(out).Encode(version)
	}
	_, err := fmt.Fprintf(out, "Happy %s/%s %s; revision %s (%s)\n", version.GOOS, version.GOARCH, version.GoVersion, version.Revision, version.Source)
	return err
}
