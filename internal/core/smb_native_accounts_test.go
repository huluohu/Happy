package core

import "testing"

func TestNativeSMBAdmissionReappliesOnlyTheReviewedSuspensions(t *testing.T) {
	assigned := map[string]bool{"primary": true, "reader": true, "writer": true}
	for _, invalid := range []struct {
		version int
		names   []string
	}{
		{0, nil}, {1, []string{}}, {1, []string{"primary"}}, {2, nil}, {2, []string{}},
		{2, []string{"guest"}}, {2, []string{"a "}}, {2, []string{"Primary"}}, {2, []string{"missing"}},
		{2, []string{"reader", "reader"}}, {2, []string{"primary", "reader", "writer"}}, {3, []string{"primary"}},
	} {
		if _, ok := NewNativeSMBAdmission(invalid.version, invalid.names, assigned); ok {
			t.Fatalf("accepted invalid policy: %v", invalid)
		}
	}
	for _, tc := range []struct {
		version int
		names   []string
		count   int
	}{
		{1, nil, 3}, {2, []string{"primary", "writer"}, 1}, {2, []string{"primary", "writer"}, 1}, {2, []string{"writer"}, 2}, {1, nil, 3},
	} {
		plan, ok := NewNativeSMBAdmission(tc.version, tc.names, assigned)
		if !ok || plan.Count() != tc.count {
			t.Fatal("wrong active roster")
		}
		registered := map[string]bool{}
		add := func(user, password string) {
			if password != "fixture" {
				t.Fatal("wrong credential")
			}
			registered[user] = true
		}
		for _, name := range []string{"primary", "reader", "writer", "spare"} {
			plan.Register(add, name, "fixture")
		}
		if len(registered) != tc.count || !registered["reader"] || registered["primary"] != (tc.count >= 2) || registered["writer"] != (tc.count == 3) || registered["spare"] {
			t.Fatal("wrong account registration")
		}
	}
	if len(assigned) != 3 || !assigned["primary"] || !assigned["writer"] {
		t.Fatal("mutated original ACL roster")
	}
}
