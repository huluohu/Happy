package dlnaservice

import (
	"errors"
	"strings"
	"unicode"
)

type predicate func(catalogEntry) bool
type searchToken struct {
	value  string
	quoted bool
}
type searchParser struct {
	tokens     []searchToken
	pos, depth int
}

func searchPredicate(s string) (predicate, error) {
	if s == "*" {
		return func(catalogEntry) bool { return true }, nil
	}
	if len(s) > 4096 {
		return nil, errors.New("search budget")
	}
	tokens, e := searchTokens(s)
	if e != nil || len(tokens) == 0 || len(tokens) > 256 {
		return nil, errors.New("search syntax")
	}
	p := searchParser{tokens: tokens}
	f, e := p.expression()
	if e != nil || p.pos != len(tokens) {
		return nil, errors.New("search syntax")
	}
	return f, nil
}
func searchTokens(s string) ([]searchToken, error) {
	out := []searchToken{}
	for i := 0; i < len(s); {
		if unicode.IsSpace(rune(s[i])) {
			i++
			continue
		}
		if s[i] == '(' || s[i] == ')' {
			out = append(out, searchToken{value: s[i : i+1]})
			i++
			continue
		}
		if s[i] == '"' {
			i++
			var b strings.Builder
			closed := false
			for i < len(s) {
				c := s[i]
				i++
				if c == '"' {
					closed = true
					break
				}
				if c == '\\' {
					if i == len(s) || (s[i] != '\\' && s[i] != '"') {
						return nil, errors.New("escape")
					}
					c = s[i]
					i++
				}
				b.WriteByte(c)
			}
			if !closed {
				return nil, errors.New("quote")
			}
			out = append(out, searchToken{value: b.String(), quoted: true})
			continue
		}
		start := i
		for i < len(s) && !unicode.IsSpace(rune(s[i])) && s[i] != '(' && s[i] != ')' && s[i] != '"' {
			i++
		}
		if i == start {
			return nil, errors.New("token")
		}
		out = append(out, searchToken{value: s[start:i]})
	}
	return out, nil
}
func (p *searchParser) at(s string) bool {
	return p.pos < len(p.tokens) && !p.tokens[p.pos].quoted && p.tokens[p.pos].value == s
}
func (p *searchParser) expression() (predicate, error) {
	left, e := p.and()
	if e != nil {
		return nil, e
	}
	for p.at("or") {
		p.pos++
		right, e := p.and()
		if e != nil {
			return nil, e
		}
		l, r := left, right
		left = func(v catalogEntry) bool { return l(v) || r(v) }
	}
	return left, nil
}
func (p *searchParser) and() (predicate, error) {
	left, e := p.term()
	if e != nil {
		return nil, e
	}
	for p.at("and") {
		p.pos++
		right, e := p.term()
		if e != nil {
			return nil, e
		}
		l, r := left, right
		left = func(v catalogEntry) bool { return l(v) && r(v) }
	}
	return left, nil
}
func (p *searchParser) term() (predicate, error) {
	if p.at("(") {
		p.pos++
		p.depth++
		if p.depth > 16 {
			return nil, errors.New("nesting")
		}
		f, e := p.expression()
		if e != nil || !p.at(")") {
			return nil, errors.New("parentheses")
		}
		p.pos++
		p.depth--
		return f, nil
	}
	if p.pos+3 > len(p.tokens) {
		return nil, errors.New("comparison")
	}
	prop, op, value := p.tokens[p.pos], p.tokens[p.pos+1], p.tokens[p.pos+2]
	p.pos += 3
	if prop.quoted || op.quoted || (prop.value != "dc:title" && prop.value != "upnp:class") {
		return nil, errors.New("property")
	}
	if op.value == "exists" {
		if value.quoted || (value.value != "true" && value.value != "false") {
			return nil, errors.New("exists")
		}
		return func(catalogEntry) bool { return value.value == "true" }, nil
	}
	if !value.quoted {
		return nil, errors.New("value")
	}
	switch op.value {
	case "=", "!=", "<", "<=", ">", ">=", "contains", "doesNotContain", "derivedfrom":
	default:
		return nil, errors.New("operator")
	}
	target := strings.ToLower(value.value)
	return func(r catalogEntry) bool {
		v := r.title
		if prop.value == "upnp:class" {
			v = r.class
		}
		v = strings.ToLower(v)
		switch op.value {
		case "=":
			return v == target
		case "!=":
			return v != target
		case "<":
			return v < target
		case "<=":
			return v <= target
		case ">":
			return v > target
		case ">=":
			return v >= target
		case "contains":
			return strings.Contains(v, target)
		case "doesNotContain":
			return !strings.Contains(v, target)
		case "derivedfrom":
			return v == target || strings.HasPrefix(v, target+".")
		}
		return false
	}, nil
}
