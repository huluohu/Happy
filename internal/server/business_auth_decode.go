package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/jsonbound"
)

// This ingress has a fixed grammar, not a recursive generic JSON schema. Tokens
// are consumed only at the root, users array and two-string member object levels.
// In particular, a ninth member is rejected before a ninth typed input is made.
func decodeBusinessAuthStage(w http.ResponseWriter, r *http.Request) (service string, users []core.BusinessAuthUserInput, ok bool) {
	invalid := func() (string, []core.BusinessAuthUserInput, bool) {
		problem(w, 400, "invalid_input")
		return "", nil, false
	}
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		problem(w, 415, "content_type")
		return "", nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, (64<<10)+1))
	defer clear(raw)
	if err != nil || len(raw) > 64<<10 || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return invalid()
	}
	// The cleanup closure owns the backing array, including if an error returns
	// nil through the named result. Strings can only be released, not erased.
	var owned []core.BusinessAuthUserInput
	var legacy core.BusinessAuthUserInput
	defer func() {
		legacy = core.BusinessAuthUserInput{}
		if !ok {
			clear(owned)
			service, users = "", nil
		}
	}()
	d := json.NewDecoder(bytes.NewReader(raw))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return invalid()
	}
	const (
		serviceField = 1 << iota
		usernameField
		passwordField
		usersField
	)
	seen := 0
	for d.More() {
		token, err = d.Token()
		if err != nil {
			return invalid()
		}
		name, isName := token.(string)
		field := 0
		switch name {
		case "service":
			field = serviceField
		case "username":
			field = usernameField
		case "password":
			field = passwordField
		case "users":
			field = usersField
		}
		legacyFields := usernameField | passwordField
		mixed := field == usersField && seen&legacyFields != 0 || field&legacyFields != 0 && seen&usersField != 0
		if !isName || field == 0 || seen&field != 0 || mixed {
			return invalid()
		}
		seen |= field
		if field == usersField {
			token, err = d.Token()
			if err != nil || token != json.Delim('[') {
				return invalid()
			}
			owned = make([]core.BusinessAuthUserInput, 0, 8)
			for d.More() {
				if len(owned) == 8 {
					return invalid()
				}
				user, valid := decodeBusinessAuthUser(d)
				if !valid {
					return invalid()
				}
				owned = append(owned, user)
				user = core.BusinessAuthUserInput{}
			}
			token, err = d.Token()
			if err != nil || token != json.Delim(']') || len(owned) == 0 {
				return invalid()
			}
			continue
		}
		value, valid := businessAuthString(d)
		if !valid {
			return invalid()
		}
		switch field {
		case serviceField:
			service = value
		case usernameField:
			legacy.Username = value
		case passwordField:
			legacy.Password = value
		}
		value = ""
	}
	token, err = d.Token()
	if err != nil || token != json.Delim('}') {
		return invalid()
	}
	// Token, rather than Decode(any), refuses a tail without recursively
	// allocating a potentially nested second document.
	if _, err = d.Token(); err != io.EOF {
		return invalid()
	}
	switch seen {
	case serviceField | usersField:
		return service, owned, true
	case serviceField | usernameField | passwordField:
		if len(raw) > 8192 {
			return invalid()
		}
		return service, []core.BusinessAuthUserInput{legacy}, true
	default:
		return invalid()
	}
}

func decodeBusinessAuthUser(d *json.Decoder) (user core.BusinessAuthUserInput, ok bool) {
	defer func() {
		if !ok {
			user = core.BusinessAuthUserInput{}
		}
	}()
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return user, false
	}
	seen := 0
	for d.More() {
		token, err = d.Token()
		if err != nil {
			return user, false
		}
		field := 0
		switch token {
		case "username":
			field = 1
		case "password":
			field = 2
		}
		if field == 0 || seen&field != 0 {
			return user, false
		}
		seen |= field
		value, valid := businessAuthString(d)
		if !valid {
			return user, false
		}
		if field == 1 {
			user.Username = value
		} else {
			user.Password = value
		}
		value = ""
	}
	token, err = d.Token()
	return user, err == nil && token == json.Delim('}') && seen == 3
}

func businessAuthString(d *json.Decoder) (string, bool) {
	token, err := d.Token()
	value, ok := token.(string)
	return value, err == nil && ok
}
