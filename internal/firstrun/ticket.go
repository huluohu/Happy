// Package firstrun prepares a fresh application directory for its first owner
// and holds the one-time setup code that proves who operates the instance.
package firstrun

import (
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// TicketName is the one-time setup code, kept inside the private application directory.
const TicketName = "first-run-ticket"

// ticketAlphabet avoids ambiguous glyphs. Its size divides 256, so a byte
// modulo indexes it without bias.
const (
	ticketAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	ticketGroup    = 8
	ticketGroups   = 4
	ticketLength   = ticketGroup * ticketGroups
	ticketFileMax  = 128
)

var errTicketUnavailable = errors.New("first_run_ticket_unavailable")

// NewCode returns 128 bits of setup entropy as four base32 groups.
func NewCode() (string, error) {
	raw := make([]byte, ticketLength)
	if _, e := rand.Read(raw); e != nil {
		return "", e
	}
	var code [ticketLength + ticketGroups - 1]byte
	for i, b := range raw {
		if i > 0 && i%ticketGroup == 0 {
			code[i+i/ticketGroup-1] = '-'
		}
		code[i+i/ticketGroup] = ticketAlphabet[int(b)%len(ticketAlphabet)]
	}
	return string(code[:]), nil
}

// Normalize accepts the code with or without group dashes, in any case.
func Normalize(code string) (string, bool) {
	if len(code) > ticketFileMax {
		return "", false
	}
	plain := make([]byte, 0, ticketLength)
	for i := 0; i < len(code); i++ {
		b := code[i]
		if b == ' ' || b == '\t' || b == '-' {
			continue
		}
		if b >= 'a' && b <= 'z' {
			b -= 'a' - 'A'
		}
		if !strings.ContainsRune(ticketAlphabet, rune(b)) || b >= utf8.RuneSelf {
			return "", false
		}
		plain = append(plain, b)
	}
	if len(plain) != ticketLength {
		return "", false
	}
	return string(plain), true
}

// Load returns the stored setup code, or "" when none exists. Only a private
// regular file of the running user is accepted.
func Load(dataDir string) (string, error) {
	root, e := os.OpenRoot(dataDir)
	if e != nil {
		return "", errTicketUnavailable
	}
	defer root.Close()
	info, e := root.Lstat(TicketName)
	if os.IsNotExist(e) {
		return "", nil
	}
	if e != nil || !ticketPrivate(info) || info.Size() > ticketFileMax {
		return "", errTicketUnavailable
	}
	f, e := root.Open(TicketName)
	if e != nil {
		return "", errTicketUnavailable
	}
	defer f.Close()
	if opened, e := f.Stat(); e != nil || !os.SameFile(info, opened) || !ticketPrivate(opened) {
		return "", errTicketUnavailable
	}
	raw, e := io.ReadAll(io.LimitReader(f, ticketFileMax+1))
	if e != nil {
		return "", errTicketUnavailable
	}
	code, ok := Normalize(strings.TrimSpace(string(raw)))
	if !ok {
		return "", errTicketUnavailable
	}
	return formatTicket(code), nil
}

// Store writes a new setup code exactly once.
func Store(dataDir, code string) error {
	plain, ok := Normalize(code)
	if !ok {
		return errors.New("first_run_ticket_invalid")
	}
	root, e := os.OpenRoot(dataDir)
	if e != nil {
		return errTicketUnavailable
	}
	defer root.Close()
	f, e := root.OpenFile(TicketName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if os.IsExist(e) {
		return errors.New("first_run_ticket_exists")
	}
	if e != nil {
		return errTicketUnavailable
	}
	if _, e = f.WriteString(formatTicket(plain) + "\n"); e == nil {
		e = f.Sync()
	}
	if closeErr := f.Close(); e == nil {
		e = closeErr
	}
	if e != nil {
		return errTicketUnavailable
	}
	d, e := os.Open(filepath.Join(dataDir))
	if e != nil {
		return errTicketUnavailable
	}
	defer d.Close()
	if e = d.Sync(); e != nil {
		return errTicketUnavailable
	}
	return nil
}

// Remove discards the setup code after the first owner exists. An absent
// ticket is not an error.
func Remove(dataDir string) error {
	if e := os.Remove(filepath.Join(dataDir, TicketName)); e != nil && !os.IsNotExist(e) {
		return errTicketUnavailable
	}
	return nil
}

func formatTicket(plain string) string {
	code := make([]byte, 0, ticketLength+ticketGroups-1)
	for i := 0; i < len(plain); i++ {
		if i > 0 && i%ticketGroup == 0 {
			code = append(code, '-')
		}
		code = append(code, plain[i])
	}
	return string(code)
}
