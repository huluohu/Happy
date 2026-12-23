package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"happy.local/happy/internal/adminsocket"
	"io"
	"os"
	"runtime"
	"unicode/utf8"
)

// The password reset for the machine's holder: `happy account reset-password`.
// It asks the running service over the admin socket, which does the change;
// the command line never touches the state file itself.
const (
	accountCommand       = "account"
	resetPasswordCommand = "reset-password"
	defaultDataDirectory = "/var/lib/happy"
)

var errAccountUsage = errors.New("account_usage")

// accountRequested recognizes the reserved command as the first argument,
// where a subcommand may appear, so a misplaced argument never falls through
// into service startup.
func accountRequested(args []string) bool {
	return len(args) > 0 && args[0] == accountCommand
}

type resetInput struct {
	Username        string `json:"username"`
	NewPassword     string `json:"newPassword"`
	ConfirmPassword string `json:"confirmPassword"`
}

func runAccount(args []string, stdin *os.File, stdout io.Writer) error {
	if len(args) == 0 || args[0] != resetPasswordCommand {
		return errAccountUsage
	}
	opts := flag.NewFlagSet(resetPasswordCommand, flag.ContinueOnError)
	opts.SetOutput(io.Discard)
	var user, data, input string
	opts.StringVar(&user, "user", "", "member whose password to reset; without it, the only member")
	opts.StringVar(&data, "data", defaultDataDirectory, "application directory holding the admin socket")
	opts.StringVar(&input, "identity-input", "", "owner-private JSON with the new password; no password in arguments")
	if opts.Parse(args[1:]) != nil || opts.NArg() != 0 {
		return errAccountUsage
	}
	if runtime.GOOS == "windows" {
		return errors.New("admin_socket_unsupported")
	}
	if utf8.RuneCountInString(user) > 48 {
		return errAccountUsage
	}
	reset, e := readResetInput(stdin, user, input)
	if e != nil {
		return e
	}
	name, e := adminsocket.Call(data, reset.Username, reset.NewPassword)
	if e != nil {
		return e
	}
	if name == "" {
		name = reset.Username
	}
	fmt.Fprintf(stdout, "Password reset for %s.\n", name)
	return nil
}

// readResetInput takes the new password twice: from an owner-private JSON
// file, or hidden from the terminal, never from arguments or the environment.
func readResetInput(stdin *os.File, user, input string) (resetInput, error) {
	if input != "" {
		raw, e := os.ReadFile(input)
		if e != nil {
			return resetInput{}, errors.New("identity_input_unavailable")
		}
		defer clear(raw)
		var fromFile resetInput
		if json.Unmarshal(raw, &fromFile) != nil || utf8.RuneCountInString(fromFile.NewPassword) == 0 {
			return resetInput{}, errors.New("identity_input_invalid")
		}
		if fromFile.ConfirmPassword != fromFile.NewPassword {
			return resetInput{}, errors.New("invalid_input")
		}
		if user != "" && fromFile.Username != "" && fromFile.Username != user {
			return resetInput{}, errors.New("invalid_input")
		}
		if fromFile.Username != "" {
			user = fromFile.Username
		}
		return resetInput{Username: user, NewPassword: fromFile.NewPassword}, nil
	}
	first, e := readHiddenLine("New password: ")
	if e != nil {
		return resetInput{}, e
	}
	second, e := readHiddenLine("Confirm password: ")
	if e != nil {
		return resetInput{}, e
	}
	if first != second {
		return resetInput{}, errors.New("invalid_input")
	}
	return resetInput{Username: user, NewPassword: first}, nil
}
