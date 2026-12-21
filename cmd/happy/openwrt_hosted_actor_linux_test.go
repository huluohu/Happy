//go:build linux

package main

import (
	"regexp"
	"strings"
)

var openWrtHostedVersion = regexp.MustCompile("^v(0|[1-9][0-9]{0,3})[.](0|[1-9][0-9]{0,3})[.](0|[1-9][0-9]{0,3})$")

func approvedOpenWRTHostedActor(get func(string) string) bool {
	if get("GITHUB_ACTIONS") != "true" || get("RUNNER_ENVIRONMENT") != "github-hosted" ||
		get("GITHUB_REPOSITORY") != "huluohu/Happy" {
		return false
	}
	ref := get("GITHUB_REF")
	switch get("GITHUB_EVENT_NAME") {
	case "push":
		return ref == "refs/heads/main" ||
			(strings.HasPrefix(ref, "refs/tags/v") && get("GITHUB_REF_PROTECTED") == "true")
	case "workflow_dispatch":
		// Set only by the trusted release candidate job on the exact bot tag.
		tag := get("HAPPY_TEST_OPENWRT_AUTOMATED_TAG")
		return get("GITHUB_ACTOR") == "github-actions[bot]" && tag != "v0.0.0" &&
			len(tag) <= 11 && openWrtHostedVersion.MatchString(tag) && ref == "refs/tags/"+tag
	default:
		return false
	}
}
