// Package schedulecron implements Happy's bounded numeric calendar syntax.
package schedulecron

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

var ErrExpression = errors.New("invalid_cron_expression")

// Expression has no externally mutable state. Wildcard syntax is retained:
// a full numeric range is not equivalent to a wildcard for the two day fields.
type Expression struct {
	text              string
	fields            [5]uint64
	dayStar, weekStar bool
}

func Parse(input string) (Expression, error) {
	var e Expression
	if len(input) == 0 || len(input) > 128 {
		return e, ErrExpression
	}
	for _, r := range input {
		if r != ' ' && !(r >= '0' && r <= '9') && r != '*' && r != '/' && r != ',' && r != '-' {
			return e, ErrExpression
		}
	}
	parts := strings.Fields(input)
	if len(parts) != 5 {
		return e, ErrExpression
	}
	bounds := [5][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	for i, s := range parts {
		bits, err := parseField(s, bounds[i][0], bounds[i][1])
		if err != nil {
			return Expression{}, err
		}
		e.fields[i] = bits
	}
	e.text = strings.Join(parts, " ")
	e.dayStar = strings.HasPrefix(parts[2], "*")
	e.weekStar = strings.HasPrefix(parts[4], "*")
	if e.fields[4]&(uint64(1)<<7) != 0 {
		e.fields[4] |= 1
	}
	// With two restricted day fields, any valid weekday can satisfy the OR.
	if !e.dayStar && !e.weekStar {
		return e, nil
	}
	days := [12]int{31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	for month, n := range days {
		if e.fields[3]&(uint64(1)<<uint(month+1)) == 0 {
			continue
		}
		for d := 1; d <= n; d++ {
			if e.fields[2]&(uint64(1)<<uint(d)) != 0 {
				return e, nil
			}
		}
	}
	return Expression{}, ErrExpression
}
func number(s string, min, max int) (int, error) {
	if s == "" || len(s) > 2 || len(s) > 1 && s[0] == '0' {
		return 0, ErrExpression
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, ErrExpression
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < min || n > max {
		return 0, ErrExpression
	}
	return n, nil
}
func parseField(s string, min, max int) (uint64, error) {
	list := strings.Split(s, ",")
	if len(list) > 32 || len(list) > 1 && strings.Contains(s, "*") {
		return 0, ErrExpression
	}
	var bits uint64
	for _, part := range list {
		sections := strings.Split(part, "/")
		if len(sections) > 2 {
			return 0, ErrExpression
		}
		base := sections[0]
		step := 1
		if len(sections) == 2 {
			var err error
			step, err = number(sections[1], 1, max-min+1)
			if err != nil {
				return 0, err
			}
			if base != "*" && !strings.Contains(base, "-") {
				return 0, ErrExpression
			}
		}
		lo, hi := min, max
		if base != "*" {
			span := strings.Split(base, "-")
			if len(span) > 2 {
				return 0, ErrExpression
			}
			var err error
			lo, err = number(span[0], min, max)
			if err != nil {
				return 0, err
			}
			hi = lo
			if len(span) == 2 {
				hi, err = number(span[1], min, max)
				if err != nil || hi < lo {
					return 0, ErrExpression
				}
			}
		}
		for v := lo; v <= hi; v += step {
			bits |= uint64(1) << uint(v)
		}
	}
	if bits == 0 {
		return 0, ErrExpression
	}
	return bits, nil
}
func (e Expression) String() string { return e.text }
func (e Expression) matchesDate(day time.Time) bool {
	if e.text == "" || e.fields[3]&(uint64(1)<<uint(day.Month())) == 0 {
		return false
	}
	dom := e.fields[2]&(uint64(1)<<uint(day.Day())) != 0
	dow := e.fields[4]&(uint64(1)<<uint(day.Weekday())) != 0
	if e.dayStar || e.weekStar {
		return dom && dow
	}
	return dom || dow
}
