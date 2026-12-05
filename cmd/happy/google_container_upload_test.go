package main

import "testing"

func TestGoogleComposeUploadAdmissionOnlyLocalHTTPS(t *testing.T) {
	listen, bind, network := "127.0.0.1:16666", "0.0.0.0:16666", "172.29.87.0/24"
	origin, input := "https://localhost:16666", "/run/happy-cloud/management-tls.json"
	if !googleComposeUploadAdmission(listen, bind, network, origin, input, true) {
		t.Fatal("expected local profile")
	}
	for _, tc := range [][5]string{
		{listen, "", network, origin, input},
		{listen, bind, "", origin, input},
		{listen, bind, "198.51.100.0/24", origin, input},
		{listen, bind, network, "https://127.0.0.1:16666", input},
		{listen, bind, network, "http://localhost:16666", input},
		{listen, bind, network, "https://localhost:16667", input},
		{listen, bind, network, origin, "/etc/unqualified"},
	} {
		if googleComposeUploadAdmission(tc[0], tc[1], tc[2], tc[3], tc[4], true) {
			t.Fatalf("unqualified profile accepted: %v", tc)
		}
	}
	if googleComposeUploadAdmission(listen, bind, network, origin, input, false) {
		t.Fatal("missing TLS accepted")
	}
}
