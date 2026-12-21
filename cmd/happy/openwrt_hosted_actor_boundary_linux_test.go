//go:build linux

package main

import "testing"

func TestOpenWRTHostedActorEntryPoints(t *testing.T) {
	for _, tt := range []struct {
		name, event, ref, actor, tag, protected, repo, runner string
		want                                                  bool
	}{
		{"main push", "push", "refs/heads/main", "maintainer", "", "false", "huluohu/Happy", "github-hosted", true},
		{"protected tag push", "push", "refs/tags/v0.1.3", "maintainer", "", "true", "huluohu/Happy", "github-hosted", true},
		{"automated release without protection", "workflow_dispatch", "refs/tags/v0.1.3", "github-actions[bot]", "v0.1.3", "false", "huluohu/Happy", "github-hosted", true},
		{"manual tag", "workflow_dispatch", "refs/tags/v0.1.3", "maintainer", "v0.1.3", "true", "huluohu/Happy", "github-hosted", false},
		{"unqualified bot", "workflow_dispatch", "refs/tags/v0.1.3", "github-actions[bot]", "", "false", "huluohu/Happy", "github-hosted", false},
		{"tag mismatch", "workflow_dispatch", "refs/tags/v0.1.2", "github-actions[bot]", "v0.1.3", "true", "huluohu/Happy", "github-hosted", false},
		{"fork", "workflow_dispatch", "refs/tags/v0.1.3", "github-actions[bot]", "v0.1.3", "true", "elsewhere/Happy", "github-hosted", false},
		{"pull request", "pull_request", "refs/heads/main", "github-actions[bot]", "v0.1.3", "true", "huluohu/Happy", "github-hosted", false},
		{"self-hosted", "workflow_dispatch", "refs/tags/v0.1.3", "github-actions[bot]", "v0.1.3", "true", "huluohu/Happy", "self-hosted", false},
		{"nonnumeric ref", "workflow_dispatch", "refs/tags/vnext", "github-actions[bot]", "vnext", "true", "huluohu/Happy", "github-hosted", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			values := map[string]string{
				"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": tt.runner, "GITHUB_REPOSITORY": tt.repo,
				"GITHUB_EVENT_NAME": tt.event, "GITHUB_REF": tt.ref, "GITHUB_ACTOR": tt.actor,
				"HAPPY_TEST_OPENWRT_AUTOMATED_TAG": tt.tag, "GITHUB_REF_PROTECTED": tt.protected,
			}
			if actual := approvedOpenWRTHostedActor(func(k string) string { return values[k] }); actual != tt.want {
				t.Fatalf("actor eligibility: got %v, want %v", actual, tt.want)
			}
		})
	}
}
