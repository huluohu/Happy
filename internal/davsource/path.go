package davsource

import (
	"bytes"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

func listSegment(s string) bool {
	return s != "" && s != "." && s != ".." && len(s) <= 255 && utf8.ValidString(s) &&
		!strings.ContainsAny(s, "\\/:") && strings.IndexFunc(s, unicode.IsControl) == -1
}

var ambiguousSegment = regexp.MustCompile(`%[0-9a-fA-F]{2}`)

// ValidRecoveryCopyName permits one different sibling under the reviewed
// backup's folder. The remote origin must still atomically refuse overwrites.
func ValidRecoveryCopyName(name, original string) bool {
	if !validUnambiguousSegment(name) {
		return false
	}

	fold := cases.Fold()
	return fold.String(name) != fold.String(norm.NFC.String(original))
}

func validUnambiguousSegment(name string) bool {
	return listSegment(name) && name == strings.TrimSpace(name) && !strings.HasSuffix(name, ".") &&
		!ambiguousSegment.MatchString(name) && norm.NFC.IsNormalString(name) &&
		strings.IndexFunc(name, func(r rune) bool { return r == utf8.RuneError || unicode.Is(unicode.Cf, r) }) == -1
}

// selectFolder appends decoded segments to the already-validated collection.
// It never accepts a second URL or uses relative URL resolution.
func selectFolder(u *url.URL, folder []string) error {
	if len(folder) == 0 {
		return nil
	}
	if len(folder) > 8 || ambiguousSegment.MatchString(u.Path) {
		return ErrInput
	}
	for _, segment := range folder {
		if !listSegment(segment) || ambiguousSegment.MatchString(segment) {
			return ErrInput
		}
	}
	u.Path += strings.Join(folder, "/") + "/"
	u.RawPath = ""
	if len(u.EscapedPath()) > 3072 {
		return ErrInput
	}
	return nil
}

func safeCollectionPath(u *url.URL) bool {
	if !strings.HasPrefix(u.Path, "/") || !strings.HasSuffix(u.Path, "/") ||
		encodedSeparator(u) {
		return false
	}
	if u.Path == "/" {
		return true
	}
	for segment := range strings.SplitSeq(u.Path[1:len(u.Path)-1], "/") {
		if !listSegment(segment) {
			return false
		}
	}
	return true
}

func encodedSeparator(u *url.URL) bool {
	escaped := strings.ToLower(u.EscapedPath())
	return strings.Contains(escaped, "%2f") || strings.Contains(escaped, "%5c")
}

func location(outer *url.URL, href string) (name string, absolute, collectionMarker, ok bool) {
	if len(href) > 4096 || href != strings.TrimSpace(href) || strings.Contains(href, "#") {
		return
	}
	u, err := url.Parse(href)
	if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || encodedSeparator(u) {
		return
	}
	absolute = u.IsAbs()
	if absolute {
		if u.Scheme != outer.Scheme || u.Host != outer.Host {
			return
		}
	} else if u.Host != "" || !strings.HasPrefix(href, "/") || strings.HasPrefix(href, "//") {
		return
	}
	if !strings.HasPrefix(u.Path, outer.Path) {
		return
	}
	if u.Path == outer.Path {
		return "", absolute, true, true
	}
	p := strings.TrimPrefix(u.Path, outer.Path)
	collectionMarker = strings.HasSuffix(p, "/")
	name = strings.TrimSuffix(p, "/")
	return name, absolute, collectionMarker, listSegment(name)
}

func groupStatus(s string) int {
	proto, rest, ok := strings.Cut(strings.TrimSpace(s), " ")
	if !ok || (proto != "HTTP/1.1" && proto != "HTTP/1.0" && proto != "HTTP/2") {
		return 0
	}
	n, _, _ := strings.Cut(rest, " ")
	if len(n) != 3 {
		return 0
	}
	v, err := strconv.Atoi(n)
	if err != nil || v < 100 || v > 599 {
		return 0
	}
	return v
}

func decodeList(source *url.URL, data []byte, includeETags bool) ([]Entry, error) {
	rows, err := decodeListRows(source, data, includeETags, false)
	if err != nil {
		return nil, err
	}
	return entryNames(rows), nil
}
func entryNames(rows []SizedEntry) []Entry {
	out := make([]Entry, len(rows))
	for i, r := range rows {
		out[i] = r.Entry
	}
	return out
}
func decodeListRows(source *url.URL, data []byte, includeETags, includeSize bool) ([]SizedEntry, error) {

	d := xml.NewDecoder(bytes.NewReader(data))
	var payload multistatus
	if d.Decode(&payload) != nil || len(payload.Responses) == 0 || len(payload.Responses) > 513 {
		return nil, ErrResponse
	}
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if c, ok := t.(xml.CharData); err == nil && ok && len(bytes.TrimSpace(c)) == 0 {
			continue
		}
		return nil, ErrResponse
	}
	items := make([]SizedEntry, 0, len(payload.Responses)-1)
	seen := make(map[string]bool, len(payload.Responses))
	var usedAbsolute bool
	for i, r := range payload.Responses {
		if len(r.Href) != 1 {
			return nil, ErrResponse
		}
		name, absolute, directoryMarker, ok := location(source, r.Href[0])
		if !ok || seen[name] || (i > 0 && usedAbsolute != absolute) {
			return nil, ErrResponse
		}
		usedAbsolute = absolute
		seen[name] = true
		if len(r.Status) == 1 && len(r.Propstat) == 0 && groupStatus(r.Status[0]) >= 400 {
			return nil, ErrUnavailable
		}
		if len(r.Status) != 0 || len(r.Propstat) == 0 || len(r.Propstat) > 24 {
			return nil, ErrResponse
		}
		gotType, directory := false, false
		var tag string
		tagsSeen := 0
		sizesSeen := 0
		size := int64(-1)
		for _, group := range r.Propstat {
			if len(group.Status) != 1 || len(group.Prop) != 1 {
				return nil, ErrResponse
			}
			status := groupStatus(group.Status[0])
			if status == 0 {
				return nil, ErrResponse
			}
			if includeETags {
				for _, field := range group.Prop[0].ETag {
					tagsSeen++
					if status == http.StatusOK && len(field.Child) == 0 && StrongETag(field.Text) {
						tag = field.Text
					}
				}
			}
			if includeSize {
				for _, field := range group.Prop[0].Size {
					sizesSeen++
					v, e := strconv.ParseInt(field.Text, 10, 64)
					if status == http.StatusOK && len(field.Child) == 0 && e == nil && v >= 0 && strconv.FormatInt(v, 10) == field.Text {
						size = v
					}
				}
			}
			if status != http.StatusOK {
				continue
			}
			for _, rt := range group.Prop[0].Type {
				if gotType || len(rt.Collection) > 1 {
					return nil, ErrResponse
				}
				gotType, directory = true, len(rt.Collection) == 1
			}
		}
		if !gotType {
			return nil, ErrUnavailable
		}
		if (directoryMarker || includeSize && name == "") && !directory {
			return nil, ErrResponse
		}
		if name != "" {
			if directory || tagsSeen != 1 {
				tag = ""
			}
			if includeSize && !directory && (sizesSeen != 1 || size < 0 || !StrongETag(tag)) {
				return nil, ErrResponse
			}
			if directory {
				size = 0
			}
			items = append(items, SizedEntry{Entry: Entry{Name: name, Directory: directory, ETag: tag}, Size: size})
		}
	}
	if !seen[""] {
		return nil, ErrResponse
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	return items, nil
}

// ValidateNativeFolderPath uses the same decoded-path rules as actual I/O.
func ValidateNativeFolderPath(endpoint string, folder []string) error {
	u, err := url.Parse(endpoint)
	if err != nil || u == nil {
		return ErrInput
	}
	return selectFolder(u, folder)
}

// SafeNativeSegment rejects ambiguous encodings in mounted provider paths.
func SafeNativeSegment(name string) bool {
	return listSegment(name) && !ambiguousSegment.MatchString(name)
}
