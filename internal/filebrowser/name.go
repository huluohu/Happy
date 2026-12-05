package filebrowser

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// ValidateName rejects invalid display metadata instead of silently renaming it.
// Names are never paths; a valid name does not authorize any filesystem access.
func ValidateName(name string) error {
	invalid := func() error { return errors.New("invalid file name") }
	if !utf8.ValidString(name) || name == "" || len(name) > 240 || utf8.RuneCountInString(name) > 120 || !norm.NFC.IsNormalString(name) || strings.HasSuffix(name, ".") {
		return invalid()
	}
	first, _ := utf8.DecodeRuneInString(name)
	last, _ := utf8.DecodeLastRuneInString(name)
	if unicode.IsSpace(first) || unicode.IsSpace(last) {
		return invalid()
	}
	for _, r := range name {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Cs, r) || r == 0x2028 || r == 0x2029 || r >= 0xfdd0 && r <= 0xfdef || r&0xffff >= 0xfffe || strings.ContainsRune(`/\:<>"|?*`, r) {
			return invalid()
		}
	}
	base, _, _ := strings.Cut(name, ".")
	base = asciiUpper(base)
	if base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" || len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '1' && base[3] <= '9' {
		return invalid()
	}
	return nil
}
func asciiUpper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - ('a' - 'A')
		}
	}
	return string(b)
}

// NameKey is the backend's pinned Unicode duplicate key. It is not a sanitizer.
// Callers validate names and scope keys by stable owner and enrollment epoch.
func NameKey(name string) string { return cases.Fold().String(norm.NFC.String(name)) }

// nameAvailable checks only current owner/epoch reservations. Receipt history
// does not reserve names, and only the source record is excluded for case changes.
func nameAvailable(d *diskImage, owner, epoch, exceptFileID, name string) bool {
	key := NameKey(name)
	for _, r := range d.Records {
		if r.Owner == owner && r.Epoch == epoch && r.Item.ID != exceptFileID && NameKey(r.Item.Name) == key {
			return false
		}
	}
	for _, st := range d.Stages {
		if st.Owner == owner && st.Epoch == epoch && NameKey(st.Stage.Name) == key {
			return false
		}
	}
	return true
}
