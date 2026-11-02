package identity

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

type Account struct {
	ID           string   `json:"id"`
	Username     string   `json:"username"`
	DisplayName  string   `json:"displayName"`
	Role         string   `json:"role"`
	Scoped       bool     `json:"scoped"`
	ServiceNames []string `json:"serviceNames"`
	Disabled     bool     `json:"disabled"`
	Deleted      bool     `json:"deleted"`
	Revision     uint64   `json:"revision"`
	AuthVersion  uint64   `json:"authVersion"`
}
type Change struct {
	Operation, TargetID, ReservedID string
	Account                         Account
	Verifier                        Verifier
}
type accountRecord struct {
	account  Account
	verifier Verifier
}
type bookData struct {
	version uint64
	epoch   string
	records []accountRecord
}

// Book is an immutable private aggregate. Generic JSON is deliberately empty;
// only MarshalPrivate/ParseBook participate in explicitly private persistence.
type Book struct{ data *bookData }

func (Book) Format(s fmt.State, _ rune) { io.WriteString(s, "[private identity book]") }

var usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{2,47}$`)
var scopePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$`)

func identityError(code string) error { return errors.New(code) }

// NewAccountID reserves server-generated account identity for a bound creation review.
func NewAccountID() string { return randomIdentity() }
func ValidNewAccount(a Account) bool {
	return a.ID == "" && a.Revision == 0 && a.AuthVersion == 0 && !a.Deleted && validAccount(a)
}
func randomIdentity() string {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(value[:])
}
func copyAccount(a Account) Account {
	a.ServiceNames = slices.Clone(a.ServiceNames)
	if a.ServiceNames == nil {
		a.ServiceNames = []string{}
	}
	return a
}
func validAccount(a Account) bool {
	if !usernamePattern.MatchString(a.Username) || !utf8.ValidString(a.DisplayName) || strings.TrimSpace(a.DisplayName) == "" || utf8.RuneCountInString(a.DisplayName) > 80 || (a.Role != "owner" && a.Role != "viewer") || len(a.ServiceNames) > 128 || (!a.Scoped && len(a.ServiceNames) > 0) || (a.Deleted && !a.Disabled) {
		return false
	}
	for _, r := range a.DisplayName {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	seen := map[string]bool{}
	for _, s := range a.ServiceNames {
		if !scopePattern.MatchString(s) || seen[s] {
			return false
		}
		seen[s] = true
	}
	return true
}
func validID(value string) bool {
	if len(value) != 64 {
		return false
	}
	b, e := hex.DecodeString(value)
	return e == nil && len(b) == 32 && value == strings.ToLower(value)
}
func validBook(data *bookData) bool {
	if data == nil || data.version == 0 || !validID(data.epoch) || len(data.records) == 0 || len(data.records) > 128 {
		return false
	}
	ids, names := map[string]bool{}, map[string]bool{}
	owners := 0
	for _, r := range data.records {
		a := r.account
		if !validAccount(a) || !validID(a.ID) || a.Revision == 0 || a.AuthVersion == 0 || a.AuthVersion > a.Revision || a.Revision > data.version || ids[a.ID] || names[a.Username] {
			return false
		}
		if _, _, err := parseVerifier(r.verifier); err != nil {
			return false
		}
		ids[a.ID] = true
		names[a.Username] = true
		if a.Role == "owner" && !a.Scoped && !a.Disabled && !a.Deleted {
			owners++
		}
	}
	return owners > 0
}
func NewBook(first Account, verifier Verifier) (Book, error) {
	if first.ID != "" || first.Revision != 0 || first.AuthVersion != 0 || first.Role != "owner" || first.Scoped || first.Disabled || first.Deleted || !validAccount(first) {
		return Book{}, identityError("identity_invalid")
	}
	first = copyAccount(first)
	first.ID = randomIdentity()
	first.Revision = 1
	first.AuthVersion = 1
	b := Book{data: &bookData{version: 1, epoch: randomIdentity(), records: []accountRecord{{first, verifier}}}}
	if !validBook(b.data) {
		return Book{}, identityError("identity_invalid")
	}
	return b, nil
}
func (b Book) Epoch() string {
	if b.data == nil {
		return ""
	}
	return b.data.epoch
}
func (b Book) Version() uint64 {
	if b.data == nil {
		return 0
	}
	return b.data.version
}
func (b Book) Accounts() []Account {
	out := []Account{}
	if b.data != nil {
		for _, r := range b.data.records {
			out = append(out, copyAccount(r.account))
		}
	}
	return out
}
func (b Book) Resolve(id string, authVersion uint64) (Account, error) {
	if b.data != nil {
		for _, r := range b.data.records {
			a := r.account
			if a.ID == id && !a.Disabled && !a.Deleted && a.AuthVersion == authVersion {
				return copyAccount(a), nil
			}
		}
	}
	return Account{}, identityError("unauthorized")
}
func (b Book) Apply(actorID string, expected uint64, change Change) (Book, error) {
	if !validBook(b.data) || (change.Operation != "create" && change.ReservedID != "") || (change.ReservedID != "" && !validID(change.ReservedID)) {
		return Book{}, identityError("identity_invalid")
	}
	authorized := false
	for _, r := range b.data.records {
		a := r.account
		if a.ID == actorID && !a.Disabled && !a.Deleted && a.Role == "owner" && !a.Scoped {
			authorized = true
		}
	}
	if !authorized {
		return Book{}, identityError("forbidden")
	}
	if expected != b.data.version {
		return Book{}, identityError("identity_conflict")
	}
	if b.data.version == ^uint64(0) {
		return Book{}, identityError("identity_capacity")
	}
	data := &bookData{version: b.data.version + 1, epoch: b.data.epoch, records: slices.Clone(b.data.records)}
	a := copyAccount(change.Account)
	if a.ID != "" || a.Revision != 0 || a.AuthVersion != 0 || a.Deleted {
		return Book{}, identityError("identity_invalid")
	}
	if change.Operation == "create" {
		if change.TargetID != "" || !validAccount(a) || len(data.records) >= 128 {
			return Book{}, identityError("identity_invalid")
		}
		for _, r := range data.records {
			if r.account.Username == a.Username {
				return Book{}, identityError("username_exists")
			}
		}
		if _, _, err := parseVerifier(change.Verifier); err != nil {
			return Book{}, identityError("identity_invalid")
		}
		a.ID = change.ReservedID
		if a.ID == "" {
			a.ID = randomIdentity()
		}
		a.Revision = 1
		a.AuthVersion = 1
		data.records = append(data.records, accountRecord{a, change.Verifier})
	} else {
		index := -1
		for i, r := range data.records {
			if r.account.ID == change.TargetID {
				index = i
				break
			}
		}
		if index < 0 || data.records[index].account.Deleted {
			return Book{}, identityError("account_missing")
		}
		old := data.records[index]
		switch change.Operation {
		case "delete":
			a = copyAccount(old.account)
			a.Disabled = true
			a.Deleted = true
		case "update":
			if !validAccount(a) || a.Username != old.account.Username {
				return Book{}, identityError("identity_invalid")
			}
			a.ID = old.account.ID
		default:
			return Book{}, identityError("identity_invalid")
		}
		a.Revision = old.account.Revision + 1
		a.AuthVersion = old.account.AuthVersion + 1
		verifier := old.verifier
		if change.Verifier.material != nil {
			if _, _, e := parseVerifier(change.Verifier); e != nil {
				return Book{}, identityError("identity_invalid")
			}
			verifier = change.Verifier
		}
		data.records[index] = accountRecord{a, verifier}
	}
	owners := 0
	for _, r := range data.records {
		a := r.account
		if a.Role == "owner" && !a.Disabled && !a.Deleted && !a.Scoped {
			owners++
		}
	}
	if owners == 0 {
		return Book{}, identityError("last_owner")
	}
	if !validBook(data) {
		return Book{}, identityError("identity_invalid")
	}
	return Book{data: data}, nil
}

type privateAccount struct {
	Account
	Verifier string `json:"verifier"`
}
type privateBook struct {
	Schema   int              `json:"schema"`
	Version  uint64           `json:"version"`
	Epoch    string           `json:"epoch"`
	Accounts []privateAccount `json:"accounts"`
}

func (b Book) MarshalPrivate() ([]byte, error) {
	if !validBook(b.data) {
		return nil, identityError("identity_invalid")
	}
	out := privateBook{Schema: 1, Version: b.data.version, Epoch: b.data.epoch, Accounts: []privateAccount{}}
	for _, r := range b.data.records {
		out.Accounts = append(out.Accounts, privateAccount{copyAccount(r.account), r.verifier.encoded()})
	}
	return json.Marshal(out)
}
func ParseBook(raw []byte) (Book, error) {
	if len(raw) > 1<<20 {
		return Book{}, identityError("identity_invalid")
	}
	var value privateBook
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&value) != nil {
		return Book{}, identityError("identity_invalid")
	}
	var extra any
	if d.Decode(&extra) != io.EOF || value.Schema != 1 {
		return Book{}, identityError("identity_invalid")
	}
	// This is a private canonical persistence format, not a general JSON import.
	// Re-encoding rejects duplicates, case aliases, missing/null fields, invalid
	// UTF-8, alternate ambiguous escapes and noncanonical structure in one place.
	canonical, e := json.Marshal(value)
	if e != nil || !utf8.Valid(raw) || !bytes.Equal(bytes.TrimSpace(raw), canonical) {
		return Book{}, identityError("identity_invalid")
	}
	data := &bookData{version: value.Version, epoch: value.Epoch, records: []accountRecord{}}
	for _, a := range value.Accounts {
		if a.ServiceNames == nil {
			return Book{}, identityError("identity_invalid")
		}
		data.records = append(data.records, accountRecord{copyAccount(a.Account), newVerifier(a.Verifier)})
	}
	if !validBook(data) {
		return Book{}, identityError("identity_invalid")
	}
	return Book{data: data}, nil
}
