// Package iconlibrary owns a bounded private icon catalog. It has no network
// fetcher, public file server, account implementation or automatic write retry.
package iconlibrary

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"image"
	_ "image/jpeg"
	"image/png"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxInputBytes = 128 << 10
const MaxIcons = 64
const MaxContentBytes = 2 << 20
const MaxSnapshotBytes = 4 << 20

var ErrInvalid = errors.New("invalid_icon")

type Asset struct {
	MediaType string `json:"mediaType"`
	Data      []byte `json:"data"`
	Hash      string `json:"hash"`
}

func Normalize(raw []byte) (Asset, error) {
	if len(raw) == 0 || len(raw) > MaxInputBytes {
		return Asset{}, ErrInvalid
	}
	var data []byte
	media := "image/svg+xml"
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("<")) {
		var e error
		data, e = normalizeSVG(raw)
		if e != nil {
			return Asset{}, ErrInvalid
		}
	} else {
		cfg, format, e := image.DecodeConfig(bytes.NewReader(raw))
		if e != nil || (format != "png" && format != "jpeg") || cfg.Width < 1 || cfg.Height < 1 || cfg.Width > 512 || cfg.Height > 512 || cfg.Width*cfg.Height > 262144 {
			return Asset{}, ErrInvalid
		}
		im, decoded, e := image.Decode(bytes.NewReader(raw))
		if e != nil || decoded != format || im.Bounds().Dx() != cfg.Width || im.Bounds().Dy() != cfg.Height {
			return Asset{}, ErrInvalid
		}
		var b bytes.Buffer
		if e = png.Encode(&b, im); e != nil {
			return Asset{}, ErrInvalid
		}
		data = b.Bytes()
		media = "image/png"
	}
	if len(data) > MaxInputBytes {
		return Asset{}, ErrInvalid
	}
	sum := sha256.Sum256(data)
	return Asset{MediaType: media, Data: data, Hash: hex.EncodeToString(sum[:])}, nil
}

// Reconstructed strict passive geometry subset. No CSS, references, text,
// namespaces other than SVG, animation, filters, links or external resources.
var numberToken = regexp.MustCompile(`^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?`)
var colorToken = regexp.MustCompile(`^(?:none|currentColor|black|white|#[0-9a-fA-F]{3}|#[0-9a-fA-F]{6})$`)

func numbers(s string, path bool) bool {
	if s == "" || len(s) > 32768 {
		return false
	}
	n := 0
	for len(s) > 0 {
		s = strings.TrimLeft(s, " ,\t\r\n")
		if s == "" {
			break
		}
		if path && strings.ContainsRune("MmZzLlHhVvCcSsQqTtAa", rune(s[0])) {
			s = s[1:]
			n++
			if n > 4096 {
				return false
			}
			continue
		}
		v := numberToken.FindString(s)
		if v == "" {
			return false
		}
		f, e := strconv.ParseFloat(v, 64)
		if e != nil || math.IsInf(f, 0) || math.IsNaN(f) || math.Abs(f) > 1e6 {
			return false
		}
		s = s[len(v):]
		n++
		if n > 4096 {
			return false
		}
	}
	return n > 0
}
func normalizeSVG(raw []byte) ([]byte, error) {
	d := xml.NewDecoder(bytes.NewReader(raw))
	var out bytes.Buffer
	e := xml.NewEncoder(&out)
	depth, count := 0, 0
	root := false
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, ErrInvalid
		}
		switch v := t.(type) {
		case xml.StartElement:
			count++
			depth++
			if count > 512 || depth > 16 || root && depth == 1 {
				return nil, ErrInvalid
			}
			if v.Name.Space != "" && v.Name.Space != "http://www.w3.org/2000/svg" {
				return nil, ErrInvalid
			}
			name := v.Name.Local
			if depth == 1 {
				if name != "svg" {
					return nil, ErrInvalid
				}
				root = true
			} else if !strings.Contains("|g|path|rect|circle|ellipse|line|polyline|polygon|", "|"+name+"|") {
				return nil, ErrInvalid
			}
			attrs := []xml.Attr{}
			seen := map[string]bool{}
			for _, a := range v.Attr {
				k := a.Name.Local
				if a.Name.Space != "" {
					return nil, ErrInvalid
				}
				if seen[k] {
					return nil, ErrInvalid
				}
				seen[k] = true
				if k == "xmlns" {
					if depth != 1 || a.Value != "http://www.w3.org/2000/svg" {
						return nil, ErrInvalid
					}
					continue
				}
				ok := false
				switch k {
				case "viewBox":
					fields := strings.Fields(a.Value)
					ok = depth == 1 && len(fields) == 4 && numbers(a.Value, false)
					if ok {
						w, _ := strconv.ParseFloat(fields[2], 64)
						h, _ := strconv.ParseFloat(fields[3], 64)
						ok = w > 0 && h > 0
					}
				case "d":
					ok = name == "path" && numbers(a.Value, true) && strings.ContainsRune("Mm", rune(a.Value[0]))
				case "points":
					ok = (name == "polygon" || name == "polyline") && numbers(a.Value, false)
				case "fill", "stroke":
					ok = colorToken.MatchString(a.Value)
				case "stroke-linecap":
					ok = a.Value == "round" || a.Value == "butt" || a.Value == "square"
				case "stroke-linejoin":
					ok = a.Value == "round" || a.Value == "miter" || a.Value == "bevel"
				case "fill-rule":
					ok = a.Value == "nonzero" || a.Value == "evenodd"
				case "width", "height", "x", "y", "x1", "x2", "y1", "y2", "cx", "cy", "r", "rx", "ry", "stroke-width", "opacity", "fill-opacity", "stroke-opacity":
					f, err := strconv.ParseFloat(a.Value, 64)
					ok = err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && math.Abs(f) <= 1e6
				default:
					return nil, ErrInvalid
				}
				if !ok {
					return nil, ErrInvalid
				}
				attrs = append(attrs, xml.Attr{Name: xml.Name{Local: k}, Value: a.Value})
			}
			if depth == 1 {
				attrs = append([]xml.Attr{{Name: xml.Name{Local: "xmlns"}, Value: "http://www.w3.org/2000/svg"}}, attrs...)
			}
			if e.EncodeToken(xml.StartElement{Name: xml.Name{Local: name}, Attr: attrs}) != nil {
				return nil, ErrInvalid
			}
		case xml.EndElement:
			depth--
			if e.EncodeToken(xml.EndElement{Name: xml.Name{Local: v.Name.Local}}) != nil {
				return nil, ErrInvalid
			}
		case xml.CharData:
			if strings.TrimSpace(string(v)) != "" {
				return nil, ErrInvalid
			}
		default:
			return nil, ErrInvalid
		}
	}
	if !root || depth != 0 {
		return nil, ErrInvalid
	}
	if e.Flush() != nil {
		return nil, ErrInvalid
	}
	return out.Bytes(), nil
}
func boundedText(s string, max int) bool {
	if s == "" || !utf8.ValidString(s) || strings.TrimSpace(s) != s || utf8.RuneCountInString(s) > max {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}
func validMetadata(name string, tags []string) bool {
	if !boundedText(name, 80) || len(tags) > 12 {
		return false
	}
	seen := map[string]bool{}
	for _, t := range tags {
		k := strings.ToLower(t)
		if !boundedText(t, 32) || seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}
func decodeExact(raw []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(out); e != nil {
		return e
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return ErrInvalid
	}
	return nil
}
