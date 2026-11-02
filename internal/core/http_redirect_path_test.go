package core

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestRedirectPathTemplatesKeepApprovedOrigin(t *testing.T) {
	for _, template := range []string{"/archive/{PATH}", "/archive{path}", "{path}"} {
		t.Run(template, func(t *testing.T) {
			g := openRedirectTest(t)
			s := redirectSpec(t, "http://"+freeAddress(t)+"/fixed", 302, "drop")
			s.HTTPRedirectURL = "http://" + s.Target + template
			s.Enabled = true
			applyShared(t, g, owner, s, "path-create")
			for _, path := range []string{"/", "/a/b/", "/%E4%B8%AD/%40host"} {
				status, location := redirectRequest(t, s, path+"?private=synthetic")
				if status != 302 {
					t.Fatal(status, location)
				}
				got, e := url.Parse(location)
				if e != nil {
					t.Fatal(e)
				}
				input, _ := url.Parse(path)
				prefix := "/archive"
				if template == "{path}" {
					prefix = ""
				}
				if got.Scheme != "http" || got.Host != s.Target || got.Path != prefix+input.Path || got.RawQuery != "" {
					t.Fatal("origin/path/query changed", location)
				}
			}
		})
	}
}
func TestRedirectPathTemplateValidation(t *testing.T) {
	s := redirectSpec(t, "http://127.0.0.1:19090/fixed", 302, "drop")
	for _, raw := range []string{"http://127.0.0.1:19090/archive/{PATH}?view=grid", "https://127.0.0.1:19090{path}"} {
		s.HTTPRedirectURL = raw
		if e := validate(s); e != nil {
			t.Error("valid template", raw, e)
		}
	}
	for _, raw := range []string{"http://127.0.0.1:19090/{path}", "http://127.0.0.1:19090/a{PATH}", "http://127.0.0.1:19090/{PATH}/tail", "http://127.0.0.1:19090/{PATH}/{PATH}", "http://127.0.0.1:19090/{host}", "http://{host}:19090/{PATH}", "http://127.0.0.1:{port}/{PATH}", "http://127.0.0.1:19090/fixed?q={PATH}", "http://127.0.0.1:19090/%7bPATH%7d", "http://127.0.0.1:19090/a/../{PATH}"} {
		s.HTTPRedirectURL = raw
		if e := validate(s); e == nil {
			t.Error("invalid accepted", raw)
		}
	}
}
func TestRedirectPathExpansionBoundsAndQuery(t *testing.T) {
	g := openRedirectTest(t)
	s := redirectSpec(t, "http://"+freeAddress(t)+"/fixed", 307, "preserve")
	s.HTTPRedirectURL = "http://" + s.Target + "/archive/{PATH}"
	s.Enabled = true
	applyShared(t, g, owner, s, "path-create")
	status, location := redirectRequest(t, s, "/leaf?q=a%2Bb")
	if status != 307 || location != "http://"+s.Target+"/archive/leaf?q=a%2Bb" {
		t.Fatal(status, location)
	}
	for _, path := range []string{"/a%2fb", "/%252fadmin", "/a/../b", "/a%00b", "//evil.invalid/path"} {
		if status, location := redirectRequest(t, s, path); status != 400 || location != "" {
			t.Fatal("unsafe input", path, status, location)
		}
	}
	if status, location := redirectRequest(t, s, "/"+strings.Repeat("x", 8100)+"?q="+strings.Repeat("y", 200)); status != http.StatusRequestURITooLong || location != "" {
		t.Fatal("oversized Location", status, len(location))
	}
}

func TestRedirectPathSummaryDoesNotExposeCredentials(t *testing.T) {
	s := redirectSpec(t, "http://127.0.0.1:19090/fixed", 302, "drop")
	for _, raw := range []string{"http://user:secret@127.0.0.1:19090/path#fragment-secret", "http://127.0.0.1:19090/archive/{PATH}?private=query-secret", "http://127.0.0.1:19090{path}?private=query-secret"} {
		s.HTTPRedirectURL = raw
		summary := SummarizeServices([]Spec{s})[0]
		if strings.Contains(summary.HTTPRedirectDestination, "secret") || strings.Contains(summary.HTTPRedirectDestination, "user:") {
			t.Error("summary exposed credentials", summary.HTTPRedirectDestination)
		}
		if strings.Contains(raw, "{PATH}") && !strings.Contains(summary.HTTPRedirectDestination, "{PATH}") {
			t.Error("summary lost template")
		}
		if strings.Contains(raw, "{path}") && !strings.Contains(summary.HTTPRedirectDestination, "{path}") {
			t.Error("summary lost root template")
		}
	}
}
func TestRedirectPathEscapedPrefixAndExactBounds(t *testing.T) {
	s := redirectSpec(t, "http://127.0.0.1:19090/fixed", 302, "drop")
	s.HTTPRedirectURL = "http://" + s.Target + "/%E4%B8%AD/{PATH}?view=a%2Bb"
	if e := validate(s); e != nil {
		t.Fatal(e)
	}
	request, _ := url.Parse("/%F0%9F%99%82/")
	rendered, status := renderRedirectLocation(s, request)
	u, e := url.Parse(rendered)
	if status != 0 || e != nil || u.Host != s.Target || u.Path != "/中/🙂/" || u.RawQuery != "view=a%2Bb" {
		t.Fatal(rendered, status, e)
	}
	s.HTTPRedirectURL = "http://" + s.Target + "/archive/{PATH}"
	prefix := len("http://" + s.Target + "/archive/")
	for _, size := range []int{8192, 8193} {
		rendered, status = renderRedirectLocation(s, &url.URL{Path: "/" + strings.Repeat("x", size-prefix)})
		if size == 8192 && (status != 0 || len(rendered) != 8192) || size == 8193 && (status != 414 || rendered != "") {
			t.Fatal(size, status, len(rendered))
		}
	}
	if rendered, status = renderRedirectLocation(s, &url.URL{Path: "/" + strings.Repeat("中", 2600)}); status != 414 || rendered != "" {
		t.Fatal("Unicode expansion bypassed bound", status, len(rendered))
	}
}
func TestRedirectPathPolicyStopAndRestart(t *testing.T) {
	g := openRedirectTest(t)
	s := redirectSpec(t, "http://"+freeAddress(t)+"/fixed", 302, "drop")
	s.Enabled = true
	applyShared(t, g, owner, s, "fixed-create")
	changed := s
	changed.HTTPRedirectURL = "http://" + s.Target + "/archive/{PATH}"
	if digest(s) == digest(changed) {
		t.Fatal("template absent from digest")
	}
	if _, e := g.Preview(owner, changed); e == nil || e.Error() != "http_request_policy_change_requires_restart" {
		t.Fatal(e)
	}
	s.Enabled = false
	applyShared(t, g, owner, s, "fixed-stop")
	applyShared(t, g, owner, changed, "path-start")
	path := g.path
	g.Close()
	fresh, e := OpenWithOptions(path, OpenOptions{ManagementHost: "console.example.test"})
	if e != nil {
		t.Fatal(e)
	}
	defer fresh.Close()
	status, location := redirectRequest(t, changed, "/leaf")
	if status != 302 || location != "http://"+s.Target+"/archive/leaf" {
		t.Fatal(status, location)
	}
}
