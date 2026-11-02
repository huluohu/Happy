package server

import (
	"happy.local/happy/internal/core"
	"io"
	"net/http"
	"strconv"
)

func (s *Server) inspectCertificate(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	// Reserve before decoding so simultaneous callers cannot each allocate an
	// escaped JSON body. The core separately bounds non-HTTP callers.
	select {
	case s.certificateBudget <- struct{}{}:
		defer func() { <-s.certificateBudget }()
	default:
		problem(w, 429, "certificate_busy")
		return
	}
	var input struct {
		certificateInput
		Hostname string `json:"hostname"`
	}
	// 64KiB of PEM can require sixfold escaping in JSON; the decoded parser
	// independently enforces the exact64KiB limit. No path or URL is accepted.
	if !decodeLimit(w, r, &input, 512<<10) {
		return
	}
	data, der, e := input.material()
	if e != nil {
		s.err(w, e)
		return
	}
	var report core.CertificateReport
	if der {
		report, e = s.gateway.InspectDERPublicCertificate(p, data, input.Hostname)
	} else {
		report, e = s.gateway.InspectPublicCertificate(p, data, input.Hostname)
	}
	if e != nil {
		if problemError, ok := e.(*core.Error); ok && problemError.Code == "certificate_busy" {
			problem(w, 429, "certificate_busy")
			return
		}
		s.err(w, e)
		return
	}
	write(w, 200, report)
}

func (s *Server) certificateInventory(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	select {
	case s.certificateBudget <- struct{}{}:
		defer func() { <-s.certificateBudget }()
	default:
		problem(w, 429, "certificate_busy")
		return
	}
	var result any
	var e error
	switch r.URL.Path {
	case "/api/certificates/export":
		var input struct {
			Name    string  `json:"name"`
			Version *uint64 `json:"version"`
			SHA256  string  `json:"sha256"`
		}
		if !decode(w, r, &input) {
			return
		}
		if input.Version == nil {
			problem(w, 400, "invalid_input")
			return
		}
		artifact, err := s.gateway.ExportPublicCertificate(p, input.Name, *input.Version, input.SHA256)
		if err != nil {
			s.err(w, err)
			return
		}
		w.Header().Set("Content-Type", artifact.ContentType)
		w.Header().Set("Content-Disposition", "attachment; filename=\""+artifact.Filename+"\"")
		w.Header().Set("X-Happy-SHA256", artifact.SHA256)
		w.Header().Set("X-Happy-Config-Version", strconv.FormatUint(artifact.Version, 10))
		w.Header().Set("Content-Length", strconv.Itoa(len(artifact.Content)))
		w.WriteHeader(200)
		io.WriteString(w, artifact.Content)
		return
	case "/api/certificates/preview":
		var input struct {
			Name string `json:"name"`
			certificateInput
			Enabled *bool `json:"enabled"`
		}
		if !decodeLimit(w, r, &input, 512<<10) {
			return
		}
		if input.Enabled == nil {
			problem(w, 400, "invalid_input")
			return
		}
		var data []byte
		var der bool
		data, der, e = input.material()
		if e != nil {
			s.err(w, e)
			return
		}
		if der {
			result, e = s.gateway.PreviewDERPublicCertificate(p, input.Name, data, *input.Enabled)
		} else {
			result, e = s.gateway.PreviewPublicCertificate(p, input.Name, string(data), *input.Enabled)
		}
	case "/api/certificates/read":
		var input struct {
			Name     string `json:"name"`
			Hostname string `json:"hostname"`
		}
		if !decode(w, r, &input) {
			return
		}
		result, e = s.gateway.ReadPublicCertificate(p, input.Name, input.Hostname)
	case "/api/certificates/restore-preview":
		var input struct {
			Name    string  `json:"name"`
			Version *uint64 `json:"version"`
		}
		if !decode(w, r, &input) {
			return
		}
		if input.Version == nil {
			problem(w, 400, "invalid_input")
			return
		}
		result, e = s.gateway.PreviewCertificateRestore(p, input.Name, *input.Version)
	}
	if e != nil {
		s.err(w, e)
		return
	}
	write(w, 200, result)
}
