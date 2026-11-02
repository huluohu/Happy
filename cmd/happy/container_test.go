package main

import "testing"

func TestContainerBindIsExplicitAndKeepsSameCanonicalManagementPort(t *testing.T) {
	for _, test := range []struct{ listen, override, want string }{{"127.0.0.1:16666", "", "127.0.0.1:16666"}, {"127.0.0.1:16666", "0.0.0.0:16666", "0.0.0.0:16666"}} {
		got, e := managementBindAddress(test.listen, test.override)
		if e != nil || got != test.want {
			t.Fatal(got, e)
		}
	}
	for _, pair := range [][2]string{{"0.0.0.0:16666", ""}, {"127.0.0.1:16666", "0.0.0.0:16667"}, {"127.0.0.1:16666", "[::]:16666"}, {"127.0.0.1:16666", "localhost:16666"}, {"127.0.0.1:16666", "0.0.0.0:016666"}, {"127.0.0.1:80", "0.0.0.0:80"}} {
		if _, e := managementBindAddress(pair[0], pair[1]); e == nil {
			t.Fatal(pair)
		}
	}
}
