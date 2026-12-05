package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"happy.local/happy/internal/core"
)

const davSourceCatalogCommand = "dav-source-catalog"

var errDAVSourceCatalogUsage = errors.New("dav_source_catalog_usage")
var errDAVSourceCatalogReceipt = errors.New("dav_source_catalog_receipt_unavailable")
var errDAVSourceCatalogCredential = errors.New("dav_source_catalog_credential_slot_unavailable")

type davSourceCatalogCLIRow struct {
	ID         string `json:"id"`
	Collection string `json:"collection"`
	PrivateLAN bool   `json:"privateLAN"`
	PrivateIP  string `json:"privateIP,omitempty"`
}

func davSourceCatalogID(s string) bool {
	suffix, ok := strings.CutPrefix(s, "dav-")
	return ok && davSourceCatalogHex(suffix, 16)
}

func davSourceCatalogHex(s string, size int) bool {
	if len(s) != size*2 || s != strings.ToLower(s) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// The catalog subcommand uses only owner-private local storage. It neither
// contacts a provider nor returns its authentication material. Mutations use
// the digest the operator observed, not a freshly substituted latest value.
func runDAVSourceCatalogCLI(args []string, out io.Writer) error {
	if out == nil {
		return errDAVSourceCatalogUsage
	}
	values := make(map[string]string, len(args))
	for _, arg := range args {
		key, value, ok := strings.Cut(arg, "=")
		if arg == "--private-lan" {
			key, value, ok = arg, "yes", true
		}
		if !ok || value == "" || values[key] != "" {
			return errDAVSourceCatalogUsage
		}
		switch key {
		case "--data", "--listen", "--expect", "--add", "--select", "--forget", "--rotate-ca", "--plan-ca", "--expect-ca", "--ca", "--private-ip", "--plan-ip", "--rebind-ip", "--expect-source", "--verify-credentials-dir":
		case "--private-lan":
			if arg != key {
				return errDAVSourceCatalogUsage
			}
		default:
			return errDAVSourceCatalogUsage
		}
		values[key] = value
	}
	if values["--data"] == "" || values["--listen"] == "" {
		return errDAVSourceCatalogUsage
	}
	var action, target string
	for _, key := range []string{"--add", "--select", "--forget", "--rotate-ca", "--plan-ca", "--plan-ip", "--rebind-ip"} {
		if value := values[key]; value != "" {
			if action != "" {
				return errDAVSourceCatalogUsage
			}
			action, target = strings.TrimPrefix(key, "--"), value
		}
	}
	var expected [32]byte
	if action != "" {
		token := values["--expect"]
		if !davSourceCatalogHex(token, len(expected)) {
			return errDAVSourceCatalogUsage
		}
		raw, _ := hex.DecodeString(token)
		copy(expected[:], raw)
	} else if values["--expect"] != "" {
		return errDAVSourceCatalogUsage
	}
	privateLAN := values["--private-lan"] != ""
	switch action {
	case "add":
		if values["--ca"] == "" || values["--private-ip"] != "" && !privateLAN {
			return errDAVSourceCatalogUsage
		}
	case "select", "forget", "rotate-ca", "plan-ca", "plan-ip", "rebind-ip":
		if !davSourceCatalogID(target) {
			return errDAVSourceCatalogUsage
		}
	}
	caAction := action == "rotate-ca" || action == "plan-ca"
	ipAction := action == "plan-ip" || action == "rebind-ip"
	credentialDirectory := values["--verify-credentials-dir"]
	if credentialDirectory != "" && !ipAction {
		return errDAVSourceCatalogUsage
	}
	if token := values["--expect-source"]; action == "rebind-ip" && !davSourceCatalogID(token) ||
		action != "rebind-ip" && token != "" {
		return errDAVSourceCatalogUsage
	}
	if ipAction && values["--private-ip"] == "" {
		return errDAVSourceCatalogUsage
	}
	if token := values["--expect-ca"]; token != "" && (action != "rotate-ca" || !davSourceCatalogHex(token, 32)) {
		return errDAVSourceCatalogUsage
	}
	if caAction && values["--ca"] == "" {
		return errDAVSourceCatalogUsage
	}
	if action != "add" && (privateLAN || !ipAction && values["--private-ip"] != "" || !caAction && values["--ca"] != "") {
		return errDAVSourceCatalogUsage
	}
	port, err := davNativeManagementPort(values["--listen"])
	if err != nil {
		return err
	}
	registry, err := core.OpenNativeDAVRegistry(values["--data"], port)
	if err != nil {
		return err
	}
	report := json.NewEncoder(out)
	var book core.NativeDAVCatalog
	var oldTarget string
	var candidate core.NativeDAVPrivateIPPlan
	if action == "plan-ip" || credentialDirectory != "" {
		candidate, err = registry.PlanSourcePrivateIP(expected, target, values["--private-ip"])
		if err != nil {
			return err
		}
		if action == "rebind-ip" && candidate.SourceID != values["--expect-source"] {
			return core.ErrNativeDAVCatalogConflict
		}
		if credentialDirectory != "" && !candidate.HasMatchingCredentialSlot(credentialDirectory, values["--data"]) {
			return errDAVSourceCatalogCredential
		}
	}
	switch action {
	case "":
		book, digest, err := registry.Catalog()
		if err != nil {
			return err
		}
		rows := make([]davSourceCatalogCLIRow, 0, len(book.Sources))
		for _, row := range book.Sources {
			s := row.Selection
			rows = append(rows, davSourceCatalogCLIRow{row.ID, s.Collection, s.PrivateLAN, s.PrivateIP})
		}
		if report.Encode(struct {
			Active   string                   `json:"active"`
			Revision uint64                   `json:"revision"`
			Digest   string                   `json:"digest"`
			Sources  []davSourceCatalogCLIRow `json:"sources"`
		}{book.Active, book.Revision, hex.EncodeToString(digest[:]), rows}) != nil {
			return errDAVSourceCatalogReceipt
		}
		return nil
	case "add":
		ca, err := loadDAVSourceCA(values["--ca"])
		if err != nil {
			return err
		}
		selected, err := registry.Prepare(target, ca, privateLAN, values["--private-ip"])
		if err != nil {
			return err
		}
		target, err = registry.SourceID(selected)
		if err != nil {
			return err
		}
		book, err = registry.AddSource(expected, selected)
		if err != nil {
			return err
		}
	case "select":
		book, err = registry.SelectSource(expected, target)
	case "forget":
		book, err = registry.ForgetSource(expected, target)
	case "plan-ip":
		if report.Encode(struct {
			Action                 string `json:"action"`
			PreviousSourceID       string `json:"previousSourceID"`
			SourceID               string `json:"sourceID"`
			Collection             string `json:"collection"`
			PreviousPrivateIP      string `json:"previousPrivateIP"`
			PrivateIP              string `json:"privateIP"`
			CASHA256               string `json:"caSHA256"`
			Applied                bool   `json:"applied"`
			CredentialSlotVerified bool   `json:"credentialSlotVerified,omitempty"`
		}{action, target, candidate.SourceID, candidate.Collection, candidate.PreviousPrivateIP,
			candidate.PrivateIP, hex.EncodeToString(candidate.CASHA256[:]), false, credentialDirectory != ""}) != nil {
			return errDAVSourceCatalogReceipt
		}
		return nil
	case "rebind-ip":
		oldTarget = target
		book, target, err = registry.RebindSourcePrivateIP(expected, oldTarget, values["--private-ip"], values["--expect-source"])
	case "rotate-ca", "plan-ca":
		ca, err := loadDAVSourceCA(values["--ca"])
		if err != nil {
			return err
		}
		caHash := sha256.Sum256(ca.Raw)
		fingerprint := hex.EncodeToString(caHash[:])
		if want := values["--expect-ca"]; want != "" && want != fingerprint {
			return core.ErrNativeDAVCatalogConflict
		}
		if action == "plan-ca" {
			next, err := registry.PlanSourceCA(expected, target, ca)
			if err != nil {
				return err
			}
			if report.Encode(struct {
				Action           string `json:"action"`
				PreviousSourceID string `json:"previousSourceID"`
				SourceID         string `json:"sourceID"`
				CASHA256         string `json:"caSHA256"`
				Applied          bool   `json:"applied"`
			}{action, target, next, fingerprint, false}) != nil {
				return errDAVSourceCatalogReceipt
			}
			return nil
		}
		before := target
		changed, next, err := registry.RotateSourceCA(expected, before, ca)
		if err != nil {
			return err
		}
		book, target, oldTarget = changed, next, before
	}
	if err != nil {
		return err
	}
	if report.Encode(struct {
		Action                 string `json:"action"`
		SourceID               string `json:"sourceID"`
		PreviousSourceID       string `json:"previousSourceID,omitempty"`
		Active                 string `json:"active"`
		Revision               uint64 `json:"revision"`
		RestartRequired        bool   `json:"restartRequired"`
		CredentialSlotVerified bool   `json:"credentialSlotVerified,omitempty"`
	}{action, target, oldTarget, book.Active, book.Revision, true, credentialDirectory != ""}) != nil {
		return errDAVSourceCatalogReceipt
	}
	return nil
}
