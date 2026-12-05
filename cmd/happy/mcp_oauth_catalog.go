package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/mcpcatalog"
)

func runMCPNativeOAuth(ctx context.Context, path string, refresh bool) error {
	preview := core.PreviewMCPOAuthInput
	if refresh {
		preview = core.PreviewMCPRefreshInput
	}
	profile, approved, e := preview(path)
	if e != nil {
		return e
	}
	terminal, e := openLocalTerminal()
	if e != nil {
		return errors.New("mcp_oauth_requires_controlling_terminal")
	}
	defer terminal.Close()
	var nonce [8]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return e
	}
	verb := "LOGIN"
	intent := "Authorize"
	effect := "This will save access locally, not call a tool."
	if refresh {
		verb, intent = "REFRESH", "Refresh"
		effect = "This will suspend old access and rotate credentials once. If the result is unconfirmed, reconnect instead of retrying."
	}
	challenge := verb + " " + hex.EncodeToString(nonce[:])
	if _, e = fmt.Fprintf(terminal, "%s MCP resource %s with issuer %s and scope %s. %s Type %s to authorize, or anything else to cancel:\n",
		intent, profile.Endpoint, profile.Issuer, profile.Scope, effect, challenge); e != nil {
		return e
	}
	if !readLocalTerminalID(ctx, terminal, challenge, time.Now().Add(30*time.Second)) {
		return mcpcatalog.ErrDeclined
	}
	if refresh {
		if e = core.RefreshMCPOAuthInput(ctx, path, approved); e != nil {
			return e
		}
		_, e = fmt.Fprintln(terminal, "OAuth access refreshed and replacement credential saved. No tool was called.")
		return e
	}
	e = core.AuthorizeMCPOAuthInput(ctx, path, approved, func(link string) error {
		_, writeErr := fmt.Fprintf(terminal, "Open in your trusted local browser within two minutes. Never share this per-attempt link.\nAuthorization URL: %s\n", link)
		return writeErr
	})
	if e != nil {
		return e
	}
	_, e = fmt.Fprintln(terminal, "OAuth connection saved. No tool was called.")
	return e
}
