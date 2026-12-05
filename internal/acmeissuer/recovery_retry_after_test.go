package acmeissuer

import (
	"net/http"
	"testing"
	"time"
)

func TestRecoveryRetryAfterNormalizesBoundedHint(t *testing.T) {
	now := time.Date(2026, time.November, 28, 16, 30, 0, 250000000, time.UTC)
	cases := []struct {
		name   string
		values []string
		want   uint32
	}{
		{"absent", nil, 0},
		{"seconds", []string{" 00121 "}, 121},
		{"zero", []string{"0"}, 0},
		{"maximum", []string{"86400"}, 86400},
		{"too-long", []string{"86401"}, 0},
		{"overflow", []string{"18446744073709551615"}, 0},
		{"negative", []string{"-1"}, 0},
		{"plus", []string{"+121"}, 0},
		{"multiple", []string{"4", "5"}, 0},
		{"combined", []string{"4, 5"}, 0},
		{"date-rounds-up", []string{now.Add(21 * time.Second).Format(http.TimeFormat)}, 21},
		{"stale", []string{now.Format(http.TimeFormat)}, 0},
		{"far-future", []string{now.Add(48 * time.Hour).Format(http.TimeFormat)}, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := recoveryRetryAfter(c.values, now); got != c.want {
				t.Errorf("got %d want %d", got, c.want)
			}
		})
	}
}
