package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/mcpcatalog"
)

type mcpProtectedOperation uint8

const (
	mcpProtectedCall mcpProtectedOperation = iota
	mcpProtectedDisconnect
	mcpProtectedRevoke
	mcpProtectedList
	mcpProtectedResources
	mcpProtectedResourcePages
	mcpProtectedResourceRead
)

func runMCPProtectedCatalog(ctx context.Context, path, name string, operation mcpProtectedOperation) error {
	if operation == mcpProtectedCall && !mcpcatalog.ValidProtectedTool(name) {
		return errors.New("mcp_protected_invalid_tool")
	}
	if operation == mcpProtectedResourceRead && !mcpcatalog.ValidProtectedResourceName(name) {
		return mcpcatalog.ErrProtectedResource
	}
	preview := core.PreviewMCPProtectedInput
	if operation == mcpProtectedRevoke {
		preview = core.PreviewMCPProtectedRevocation
	}
	authority, fingerprint, e := preview(path)
	if e != nil {
		return e
	}
	terminal, e := openLocalTerminal()
	if e != nil {
		return errors.New("mcp_protected_requires_controlling_terminal")
	}
	defer terminal.Close()
	var nonce [8]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return e
	}
	label := "CALL"
	description := fmt.Sprintf("Only proceed if you control %s and have reviewed tool %s. No arguments will be sent. If you enabled automatic OAuth refresh, it may refresh expired access once before this call. A read-only claim is not a guarantee.", authority, name)
	switch operation {
	case mcpProtectedList:
		label = "LIST"
		description = fmt.Sprintf("Only proceed if you control %s. Happy will send its saved access token to read tool names, without calling a tool. If enabled, expired OAuth access may refresh once before listing.", authority)
	case mcpProtectedResources:
		label = "RESOURCES"
		description = fmt.Sprintf("Only proceed if you control %s. Happy will send its saved access token to list resource names only. It will not open resources, call tools or refresh OAuth access.", authority)
	case mcpProtectedResourcePages:
		label = "RESOURCES"
		description = fmt.Sprintf("Only proceed if you control %s. Happy will send its saved access token to list up to four pages of resource names from this source only. It will not open resources, call tools or refresh OAuth access.", authority)
	case mcpProtectedResourceRead:
		label = "DISCOVER"
		description = fmt.Sprintf("Only proceed if you control %s. Happy will use its saved access token to identify resource %s. It will not read the contents until separately confirmed.", authority, strconv.QuoteToGraphic(name))
	case mcpProtectedDisconnect:
		label = "DISCONNECT"
		description = fmt.Sprintf("Remove Happy's saved local access to %s. This will not contact the provider or revoke its token.", authority)
	case mcpProtectedRevoke:
		label = "REVOKE"
		description = fmt.Sprintf("Remove Happy's saved local access, then send its former access token once to the approved provider at %s for revocation.", authority)
	}
	challenge := label + " " + hex.EncodeToString(nonce[:])
	if _, e = fmt.Fprintf(terminal, "%s Type %s to authorize, or anything else to cancel:\n", description, challenge); e != nil {
		return e
	}
	if !readLocalTerminalID(ctx, terminal, challenge, time.Now().Add(30*time.Second)) {
		return mcpcatalog.ErrDeclined
	}
	if operation == mcpProtectedList {
		names, limited, e := core.ListMCPProtectedInput(ctx, path, fingerprint)
		if e != nil {
			return e
		}
		return writeMCPNames(terminal, names, limited, "Reported tool names only. No tool was called.", "No displayable tool names.")
	}
	if operation == mcpProtectedResources {
		names, limited, e := core.ListMCPProtectedResourceNames(ctx, path, fingerprint)
		if e != nil {
			return e
		}
		return writeMCPNames(terminal, names, limited, "Reported resource names only. No resource was opened.", "No displayable resource names.")
	}
	if operation == mcpProtectedResourcePages {
		names, limited, e := core.ListMCPProtectedResourcePages(ctx, path, fingerprint)
		if e != nil {
			return e
		}
		return writeMCPNamesWithLimit(terminal, names, limited, "Reported resource names only. No resource was opened.",
			"No displayable resource names.", "Partial resource list. Some names may be omitted.")
	}
	if operation == mcpProtectedResourceRead {
		uri, err := core.PreviewMCPProtectedPlainText(ctx, path, fingerprint, name)
		if err != nil {
			return err
		}
		if _, err = rand.Read(nonce[:]); err != nil {
			return err
		}
		challenge = "READ " + hex.EncodeToString(nonce[:])
		if _, err = fmt.Fprintf(terminal, "Read one text resource %s (%s) from %s? The returned text will not be executed or sent to an assistant. Type %s to authorize, or anything else to cancel:\n",
			strconv.QuoteToGraphic(name), strconv.QuoteToGraphic(uri), authority, challenge); err != nil {
			return err
		}
		if !readLocalTerminalID(ctx, terminal, challenge, time.Now().Add(30*time.Second)) {
			return mcpcatalog.ErrDeclined
		}
		content, err := core.ReadMCPProtectedPlainText(ctx, path, fingerprint, name, uri)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(terminal, "Provider text (untrusted): %s\n", strconv.QuoteToGraphic(content))
		return err
	}
	if operation == mcpProtectedRevoke {
		if e = core.RevokeMCPProtectedInput(ctx, path, fingerprint); e != nil {
			return e
		}
		_, e = fmt.Fprintln(terminal, "MCP locally disconnected. Provider acknowledged the revocation request.")
		return e
	}
	if operation == mcpProtectedDisconnect {
		if e = core.DisconnectMCPProtectedInput(ctx, path, fingerprint); e != nil {
			return e
		}
		_, e = fmt.Fprintln(terminal, "MCP locally disconnected. Provider token was not revoked.")
		return e
	}
	result, e := core.CallMCPProtectedInput(ctx, path, fingerprint, name)
	if e != nil {
		return e
	}
	_, e = fmt.Fprintf(terminal, "Provider text (untrusted): %s\n", strconv.QuoteToGraphic(result))
	return e
}
