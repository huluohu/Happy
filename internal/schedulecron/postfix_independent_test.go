package schedulecron

import (
	"fmt"
	"testing"
	"time"
)

func TestIndependentPostfixYearBoundary(t *testing.T) {
	e, _ := Parse("* * * * *")
	for _, z := range []string{"America/New_York", "Australia/Sydney", "Europe/London", "Pacific/Auckland", "Asia/Shanghai", "UTC", "Africa/Casablanca", "America/Santiago"} {
		l, err := time.LoadLocation(z)
		if err != nil {
			t.Fatal(err)
		}
		for _, y := range []int{2039, 2040, 2041, 2096, 2100} {
			for d := 28; d <= 34; d++ {
				a := time.Date(y, 12, d, 12, 34, 0, 0, time.UTC)
				t.Run(fmt.Sprintf("%s/%s", z, a.Format(time.RFC3339)), func(t *testing.T) {
					got, err := e.Next(a, l)
					want := a.Add(time.Minute)
					if err != nil || !got.Equal(want) {
						t.Fatalf("got %v %v want %v", got, err, want)
					}
				})
			}
		}
	}
}
func TestIndependentPostfixBounds(t *testing.T) {
	e, _ := Parse("* * * * *")
	a := time.Date(2040, 12, 31, 12, 0, 0, 0, time.UTC)
	if _, err := e.Next(a, time.FixedZone("outside", 27*3600)); err == nil {
		t.Fatal("offset bound weakened")
	}
	if _, err := e.Next(a, nil); err == nil {
		t.Fatal("nil admitted")
	}
	if _, err := e.Next(time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), time.UTC); err == nil {
		t.Fatal("year bound weakened")
	}
}
