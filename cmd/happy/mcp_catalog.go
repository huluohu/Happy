package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode"

	"happy.local/happy/internal/mcpcatalog"
)

// A foreground local operator has no access to the management Gateway through this command.
func runMCPCatalog(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 3 && args[0] == "--connect-protected-oauth" && args[1] == "--private-connection" {
		return runMCPNativeOAuth(ctx, args[2], false)
	}
	if len(args) == 3 && args[0] == "--refresh-protected-oauth" && args[1] == "--private-connection" {
		return runMCPNativeOAuth(ctx, args[2], true)
	}
	if len(args) == 4 && args[0] == "--call-reviewed-protected-tool" && args[2] == "--private-connection" {
		return runMCPProtectedCatalog(ctx, args[3], args[1], mcpProtectedCall)
	}
	if len(args) == 3 && args[0] == "--disconnect-protected" && args[1] == "--private-connection" {
		return runMCPProtectedCatalog(ctx, args[2], "", mcpProtectedDisconnect)
	}
	if len(args) == 3 && args[0] == "--list-protected-tools" && args[1] == "--private-connection" {
		return runMCPProtectedCatalog(ctx, args[2], "", mcpProtectedList)
	}
	if len(args) == 3 && args[0] == "--list-protected-resources" && args[1] == "--private-connection" {
		return runMCPProtectedCatalog(ctx, args[2], "", mcpProtectedResources)
	}
	if len(args) == 3 && args[0] == "--list-protected-resource-pages" && args[1] == "--private-connection" {
		return runMCPProtectedCatalog(ctx, args[2], "", mcpProtectedResourcePages)
	}
	if len(args) == 4 && args[0] == "--read-protected-resource" && args[2] == "--private-connection" {
		return runMCPProtectedCatalog(ctx, args[3], args[1], mcpProtectedResourceRead)
	}
	if len(args) == 3 && args[0] == "--revoke-protected" && args[1] == "--private-connection" {
		return runMCPProtectedCatalog(ctx, args[2], "", mcpProtectedRevoke)
	}
	if len(args) == 4 && args[0] == "--call-reviewed-local-tool" && args[2] == "--no-auth-loopback-catalog" {
		return runMCPCatalogTool(ctx, args[3], args[1])
	}
	if len(args) == 3 && (args[0] == "--view-text" || args[0] == "--find-text") && args[1] == "--no-auth-loopback-catalog" {
		return runMCPCatalogView(ctx, args[2], args[0] == "--find-text")
	}
	if len(args) == 3 && (args[0] == "--tool-names" || args[0] == "--verified-tool-names") && args[1] == "--no-auth-loopback-catalog" {
		read := mcpcatalog.ReadToolNames
		verified := args[0] == "--verified-tool-names"
		if verified {
			read = mcpcatalog.ReadVerifiedToolNames
		}
		names, limited, err := read(ctx, args[2])
		if err != nil {
			return err
		}
		if verified {
			return writeMCPNames(out, names, limited, "Provider reports MCP "+mcpcatalog.ToolCatalogProtocol+" and tools support. No tool was called:", "No displayable tool names.")
		}
		return writeMCPToolNames(out, names, limited)
	}
	if len(args) == 3 && args[0] == "--resource-template-names" && args[1] == "--no-auth-loopback-catalog" {
		names, limited, err := mcpcatalog.ReadResourceTemplateNames(ctx, args[2])
		if err != nil {
			return err
		}
		return writeMCPNames(out, names, limited, "Reported resource template names only. No resource was read:", "No displayable resource template names.")
	}
	if len(args) != 2 || args[0] != "--no-auth-loopback-catalog" {
		return errors.New("usage: happy mcp-catalog [--view-text | --find-text | --tool-names | --verified-tool-names | --resource-template-names] --no-auth-loopback-catalog PORT; or happy mcp-catalog --call-reviewed-local-tool NAME --no-auth-loopback-catalog PORT; or happy mcp-catalog --call-reviewed-protected-tool NAME --private-connection FILE; or happy mcp-catalog --disconnect-protected --private-connection FILE; or happy mcp-catalog --revoke-protected --private-connection FILE; or happy mcp-catalog [--list-protected-tools | --list-protected-resources | --list-protected-resource-pages] --private-connection FILE; or happy mcp-catalog --read-protected-resource NAME --private-connection FILE; or happy mcp-catalog --connect-protected-oauth --private-connection FILE; or happy mcp-catalog --refresh-protected-oauth --private-connection FILE")
	}
	rows, limited, err := mcpcatalog.Read(ctx, args[1])
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(out, "Operator-designated same-device catalog (names and media types only):"); err != nil {
		return err
	}
	for _, row := range rows {
		if _, err := fmt.Fprintf(out, "%s\t%s\n", row.Name, row.MIME); err != nil {
			return err
		}
	}
	if len(rows) == 0 {
		if _, err := fmt.Fprintln(out, "No displayable metadata."); err != nil {
			return err
		}
	}
	if limited {
		if _, err := fmt.Fprintln(out, "Results limited to one bounded page; some items may be omitted."); err != nil {
			return err
		}
	}
	return nil
}

func writeMCPToolNames(out io.Writer, names []string, limited bool) error {
	return writeMCPNames(out, names, limited, "Reported tool names only. No tool was called:", "No displayable tool names.")
}

func writeMCPNames(out io.Writer, names []string, limited bool, heading, empty string) error {
	return writeMCPNamesWithLimit(out, names, limited, heading, empty, "Results limited to one bounded page; some names may be omitted.")
}

func writeMCPNamesWithLimit(out io.Writer, names []string, limited bool, heading, empty, limitMessage string) error {
	if _, err := fmt.Fprintln(out, heading); err != nil {
		return err
	}
	for _, name := range names {
		if _, err := fmt.Fprintln(out, "-", name); err != nil {
			return err
		}
	}
	if len(names) == 0 {
		if _, err := fmt.Fprintln(out, empty); err != nil {
			return err
		}
	}
	if limited {
		_, err := fmt.Fprintln(out, limitMessage)
		return err
	}
	return nil
}

func runMCPCatalogView(ctx context.Context, port string, find bool) error {
	terminal, err := openLocalTerminal()
	if err != nil {
		return errors.New("mcp_catalog_view_requires_controlling_terminal")
	}
	defer terminal.Close()
	started := time.Now()
	ctx, cancel := context.WithDeadline(ctx, started.Add(32*time.Second))
	defer cancel()
	var literal string
	text, err := mcpcatalog.View(ctx, port, func(rows []mcpcatalog.Entry) (int, error) {
		if _, err := fmt.Fprintln(terminal, "Operator-designated same-device catalog:"); err != nil {
			return -1, err
		}
		for i, row := range rows {
			if _, err := fmt.Fprintf(terminal, "%d. %s\n", i+1, row.Name); err != nil {
				return -1, err
			}
		}
		if _, err := fmt.Fprintln(terminal, "Type one item number (anything else cancels):"); err != nil {
			return -1, err
		}
		expires := started.Add(30 * time.Second)
		value, ok := readLocalTerminalLine(ctx, terminal, expires)
		number, err := strconv.Atoi(value)
		if !ok || err != nil || number < 1 || number > len(rows) || strconv.Itoa(number) != value {
			return -1, mcpcatalog.ErrDeclined
		}
		if find {
			if _, err := fmt.Fprintln(terminal, "Type one case-sensitive literal to find locally (do not enter secrets):"); err != nil {
				return -1, err
			}
			literal, ok = readLocalTerminalLine(ctx, terminal, expires)
			if !ok || !validCatalogLiteral(literal) {
				return -1, mcpcatalog.ErrDeclined
			}
		}
		challenge := "VIEW " + value
		if _, err := fmt.Fprintf(terminal, "Selected: %s. To display its text here, type %s (anything else cancels):\n", rows[number-1].Name, challenge); err != nil {
			return -1, err
		}
		if !readLocalTerminalID(ctx, terminal, challenge, expires) {
			return -1, mcpcatalog.ErrDeclined
		}
		return number - 1, nil
	})
	if err != nil {
		return err
	}
	if find {
		return writeMCPCatalogMatches(terminal, text, literal)
	}
	_, err = fmt.Fprintf(terminal, "=== Catalog item text ===\n%s\n=== End catalog item text ===\n", text)
	return err
}

func validCatalogLiteral(value string) bool {
	if len(value) > 96 || strings.TrimSpace(value) == "" {
		return false
	}
	for _, r := range value {
		if !unicode.IsPrint(r) || r == unicode.ReplacementChar {
			return false
		}
	}
	return true
}

// Only called with validated, bounded plain text from the confirmed read.
func writeMCPCatalogMatches(out io.Writer, text, literal string) error {
	if !validCatalogLiteral(literal) {
		return mcpcatalog.ErrDeclined
	}
	matched := 0
	for index, line := range strings.Split(text, "\n") {
		if strings.Contains(line, literal) {
			if _, err := fmt.Fprintf(out, "%d: %s\n", index+1, line); err != nil {
				return err
			}
			matched++
		}
	}
	if matched == 0 {
		_, err := fmt.Fprintln(out, "No matching lines.")
		return err
	}
	_, err := fmt.Fprintf(out, "%d matching lines.\n", matched)
	return err
}

func runMCPCatalogTool(ctx context.Context, port, name string) error {
	if !mcpcatalog.ValidLocalToolTarget(port, name) {
		return errors.New("mcp_local_tool_invalid_target")
	}
	terminal, err := openLocalTerminal()
	if err != nil {
		return errors.New("mcp_local_tool_requires_controlling_terminal")
	}
	defer terminal.Close()
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	challenge := "CALL " + hex.EncodeToString(nonce[:])
	if _, err := fmt.Fprintf(terminal, "Only proceed if you control the server at 127.0.0.1:%s and have reviewed tool %s. Its read-only claim is not a guarantee. No arguments will be sent. Type %s to authorize one call, or anything else to cancel:\n", port, name, challenge); err != nil {
		return err
	}
	if !readLocalTerminalID(ctx, terminal, challenge, time.Now().Add(30*time.Second)) {
		return mcpcatalog.ErrDeclined
	}
	result, err := mcpcatalog.CallLocalZeroArgumentTool(ctx, port, name)
	if err != nil {
		return err
	}
	// Quote provider text; never render it as instructions or terminal controls.
	_, err = fmt.Fprintf(terminal, "Provider text (untrusted): %s\n", strconv.QuoteToGraphic(result))
	return err
}
