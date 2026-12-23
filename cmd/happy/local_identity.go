package main

import (
	"context"
	"encoding/json"
	"errors"
	"happy.local/happy/internal/core"
	"io"
	"os"
	"path/filepath"
)

func executeLocalIdentity(ctx context.Context, directory, action, input, policyPath string, output io.Writer, confirm func(context.Context, core.LocalIdentityPlan) bool) error {
	if action == "recover" || action == "resume" {
		return errors.New("local_recovery_authorization_required")
	}
	if ctx.Err() != nil {
		return errors.New("local_confirmation_cancelled")
	}
	if action != "initialize" {
		return errors.New("local_operation_unavailable")
	}
	policy, e := core.LoadLocalIdentityPolicy(policyPath)
	if e != nil {
		return e
	}
	c, e := core.OpenLocalIdentity(filepath.Join(directory, "state.json"), policy)
	if e != nil {
		return e
	}
	defer c.Close()
	plan, e := c.PreviewFile(action, input)
	if e != nil {
		return e
	}
	encoder := json.NewEncoder(output)
	if e = encoder.Encode(struct {
		Plan core.LocalIdentityPlan `json:"plan"`
	}{plan}); e != nil {
		return errors.New("local_review_output_failed")
	}
	if confirm == nil || !confirm(ctx, plan) || ctx.Err() != nil {
		c.Cancel(plan.ID)
		return errors.New("local_confirmation_cancelled")
	}
	job, e := c.Execute(plan.ID, true)
	if job.ID != "" {
		if outputError := encoder.Encode(struct {
			Job core.Job `json:"job"`
		}{job}); outputError != nil {
			return errors.New("outcome_unknown")
		}
	}
	return e
}

// The production path opens a fixed controlling terminal BEFORE policy/secret
// input or custody. The injected opener/confirmation exist only in private
// command functions for native synthetic tests, never flags/HTTP/config.
func localIdentityWithTerminal(ctx context.Context, directory, action, input, policy string, output io.Writer, open func() (*os.File, error)) error {
	if action == "recover" || action == "resume" {
		return errors.New("local_recovery_authorization_required")
	}
	terminal, e := open()
	if e != nil {
		return errors.New("local_terminal_required")
	}
	defer terminal.Close()
	info, e := terminal.Stat()
	if e != nil || info.Mode()&os.ModeCharDevice == 0 {
		return errors.New("local_terminal_required")
	}
	return executeLocalIdentity(ctx, directory, action, input, policy, output, func(ctx context.Context, p core.LocalIdentityPlan) bool {
		return confirmLocalTerminal(ctx, terminal, p)
	})
}
func runLocalIdentity(ctx context.Context, directory, action, input, policy string, output io.Writer) error {
	if action != "initialize" {
		return errors.New("local_operation_unavailable")
	}
	return localIdentityWithTerminal(ctx, directory, action, input, policy, output, openLocalTerminal)
}
