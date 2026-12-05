package main

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"happy.local/happy/internal/core"
)

const smbConfigPreviewCommand = "smb-config-preview"

func runSMBConfigPreview(args []string, out io.Writer) error {
	bad := func() error { return fmt.Errorf("smb_preview_usage") }
	if len(args) != 4 {
		return bad()
	}
	values := make(map[string]string, 4)
	for _, arg := range args {
		name, value, ok := strings.Cut(arg, "=")
		if !ok || value == "" || values[name] != "" {
			return bad()
		}
		switch name {
		case "--share-dir", "--state-dir", "--username", "--port":
			values[name] = value
		default:
			return bad()
		}
	}
	port, err := strconv.Atoi(values["--port"])
	if err != nil || strconv.Itoa(port) != values["--port"] {
		return bad()
	}
	candidate, err := core.PreviewSMBReadOnlyConfig(values["--share-dir"], values["--state-dir"], values["--username"], port)
	if err != nil {
		return err
	}
	_, err = io.WriteString(out, candidate)
	return err
}
