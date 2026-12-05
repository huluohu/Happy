package main

import (
	"context"
	"errors"
	"flag"
	"happy.local/happy/internal/mcpstdio"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
)

type mcpModeFlag struct {
	value bool
	count int
}

func (f *mcpModeFlag) String() string   { return strconv.FormatBool(f.value) }
func (f *mcpModeFlag) IsBoolFlag() bool { return true }
func (f *mcpModeFlag) Set(value string) error {
	v, err := strconv.ParseBool(value)
	if err != nil {
		return errors.New("mcp_stdio_conflict")
	}
	f.value, f.count = v, f.count+1
	return nil
}

type mcpInputFlag struct {
	value string
	count int
}

func (f *mcpInputFlag) String() string         { return "" }
func (f *mcpInputFlag) Set(value string) error { f.value, f.count = value, f.count+1; return nil }

func mcpStdioRequested(args []string) bool {
	for _, arg := range args {
		for _, name := range []string{"mcp-stdio", "mcp-credential-file", "mcp-credential-fd"} {
			if arg == "-"+name || arg == "--"+name || strings.HasPrefix(arg, "-"+name+"=") || strings.HasPrefix(arg, "--"+name+"=") {
				return true
			}
		}
	}
	return false
}

func admitMCPStdio(fs *flag.FlagSet, mode *mcpModeFlag, file, fd *mcpInputFlag) (uintptr, error) {
	conflict := mode.count != 1 || !mode.value || fs.NArg() != 0 || file.count+fd.count != 1
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "mcp-stdio", "mcp-credential-file", "mcp-credential-fd":
		default:
			conflict = true
		}
	})
	var descriptor uintptr
	if file.count == 1 && file.value == "" {
		conflict = true
	}
	if fd.count == 1 {
		n, err := strconv.ParseUint(fd.value, 10, 31)
		if err != nil || n < 3 || strconv.FormatUint(n, 10) != fd.value {
			conflict = true
		} else {
			descriptor = uintptr(n)
		}
	}
	if conflict {
		return 0, errors.New("mcp_stdio_conflict")
	}
	return descriptor, nil
}

func runMCPStdio(file string, fd uintptr) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTSTP)
	defer stop()
	var credential mcpstdio.Credential
	var err error
	if fd != 0 {
		credential, err = mcpstdio.LoadCredentialFD(fd)
	} else {
		credential, err = mcpstdio.LoadCredentialFile(file)
	}
	if err != nil {
		return errors.New("mcp_stdio_credential_invalid")
	}
	if ctx.Err() != nil {
		return errors.New("mcp_stdio_cancelled")
	}
	client, err := mcpstdio.NewClient(credential)
	if err != nil {
		return errors.New("mcp_stdio_credential_invalid")
	}
	defer client.Close()
	input, output, err := mcpstdio.PrepareStdio(os.Stdin.Fd(), os.Stdout.Fd())
	if err != nil {
		return errors.New("mcp_stdio_unavailable")
	}
	defer input.Close()
	defer output.Close()
	if err := mcpstdio.RunStdio(ctx, input, output, client.Read); err != nil {
		if ctx.Err() != nil {
			return errors.New("mcp_stdio_cancelled")
		}
		return errors.New("mcp_stdio_failed")
	}
	return nil
}
