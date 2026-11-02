package core

import (
	"net/url"
	"strings"
)

const redirectPathSentinel = "happy-request-path"

// Only a single final path placeholder is recognized. Replacing it with a
// harmless path sentinel lets the ordinary URI/approved Target validator own
// scheme/authority and fixed-path validation, including lowercase root form.
func parseRedirectURL(raw string) (*url.URL, string, error) {
	path, query, hasQuery := strings.Cut(raw, "?")
	token := ""
	count := strings.Count(raw, "{PATH}") + strings.Count(raw, "{path}")
	if count > 0 {
		if count != 1 {
			return nil, "", fail("invalid_http_redirect_policy")
		}
		if strings.HasSuffix(path, "{PATH}") {
			token = "{PATH}"
		} else if strings.HasSuffix(path, "{path}") {
			token = "{path}"
		} else {
			return nil, "", fail("invalid_http_redirect_policy")
		}
		prefix := strings.TrimSuffix(path, token)
		if token == "{PATH}" && !strings.HasSuffix(prefix, "/") || token == "{path}" && strings.HasSuffix(prefix, "/") {
			return nil, "", fail("invalid_http_redirect_policy")
		}
		replacement := redirectPathSentinel
		if token == "{path}" {
			replacement = "/" + replacement
		}
		path = prefix + replacement
	}
	masked := path
	if hasQuery {
		masked += "?" + query
	}
	if strings.ContainsAny(masked, "{}") {
		return nil, "", fail("invalid_http_redirect_policy")
	}
	u, e := url.Parse(masked)
	if e != nil || u.String() != masked {
		return nil, "", fail("invalid_http_redirect_policy")
	}
	return u, token, nil
}

func renderRedirectLocation(policy Spec, request *url.URL) (string, int) {
	location := policy.HTTPRedirectURL
	u, token, e := parseRedirectURL(location)
	if e != nil {
		return "", 400
	}
	if token != "" {
		path, status := proxyPath(request, "/", false)
		if status != 0 {
			return "", 400
		}
		if token == "{PATH}" {
			u.Path = strings.TrimSuffix(u.Path, redirectPathSentinel) + strings.TrimPrefix(path, "/")
		} else {
			u.Path = strings.TrimSuffix(u.Path, "/"+redirectPathSentinel) + path
		}
		u.RawPath = ""
		location = u.String()
	}
	if policy.HTTPRedirectQuery == "preserve" && request.RawQuery != "" {
		location += "?" + request.RawQuery
	}
	if len(location) > 8192 {
		return "", 414
	}
	return location, 0
}

// Read summaries never include userinfo, fragments or query values, even when
// called defensively on a Spec that has not passed the gateway validator.
func redirectPathSummary(raw string) string {
	u, token, e := parseRedirectURL(raw)
	if e != nil {
		return ""
	}
	path := u.EscapedPath()
	if token == "{PATH}" {
		path = strings.TrimSuffix(path, redirectPathSentinel) + token
	} else if token == "{path}" {
		path = strings.TrimSuffix(path, "/"+redirectPathSentinel) + token
	}
	return u.Scheme + "://" + u.Host + path
}
