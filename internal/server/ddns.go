package server

import (
	"happy.local/happy/internal/core"
	"net/http"
)

func (s *Server) ddnsFixture(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	var result any
	var e error
	switch r.URL.Path {
	case "/api/ddns/fixture-preview":
		var input struct {
			Name string `json:"name"`
		}
		if !decode(w, r, &input) {
			return
		}
		result, e = s.gateway.PreviewDDNSFixture(p, input.Name)
	case "/api/ddns/verify-fixture":
		var input struct {
			JobID string `json:"jobId"`
		}
		if !decode(w, r, &input) {
			return
		}
		result, e = s.gateway.VerifyDDNSFixture(p, input.JobID)
	}
	if e != nil {
		s.err(w, e)
		return
	}
	write(w, 200, result)
}
