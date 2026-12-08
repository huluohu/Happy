package server

import (
	"happy.local/happy/internal/core"
	"net/http"
)

// The sensitive decoder requires explicit top-level JSON names.
type frontendManualCustodyInput struct {
	Action  string `json:"action"`
	Listen  string `json:"listen"`
	Version uint64 `json:"version"`
	Review  string `json:"review,omitempty"`
	Confirm bool   `json:"confirm,omitempty"`
	KeyPEM  string `json:"keyPEM,omitempty"`
}

func (s *Server) frontendTLS(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if r.URL.Path == "/api/http/tls/device-gate" {
		w.Header().Set("Cache-Control", "no-store")
		switch r.Method {
		case http.MethodGet:
			view, err := s.gateway.ReadFrontendDeviceGate(p)
			if err != nil {
				s.err(w, err)
				return
			}
			write(w, 200, view)
		case http.MethodPost:
			var cmd core.FrontendDeviceCommand
			if !decodeFrontendTLS(w, r, &cmd) {
				return
			}
			out, err := s.gateway.SetFrontendDeviceGate(p, cmd)
			if err != nil {
				s.err(w, err)
				return
			}
			write(w, 200, out)
		default:
			problem(w, 405, "method")
		}
		return
	}
	if r.URL.Path == "/api/http/tls/compose-pair-setup" {
		s.composePairRenewal(w, r, p)
		return
	}
	if r.URL.Path == "/api/http/tls/managed-sender" {
		s.frontendTLSManagedSender(w, r, p)
		return
	}
	if r.URL.Path == "/api/http/tls/managed-receiver" || r.URL.Path == "/api/http/tls/frontend-receiver" {
		s.frontendTLSManagedReceiver(w, r, p, r.URL.Path == "/api/http/tls/frontend-receiver")
		return
	}
	if r.URL.Path == "/api/http/tls" {
		if r.Method != "GET" {
			problem(w, 405, "method")
			return
		}
		state, e := s.gateway.ReadFrontendTLS(p)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, state)
		return
	}
	if r.Method != "POST" {
		problem(w, 405, "method")
		return
	}
	switch r.URL.Path {
	case "/api/http/tls/file-source":
		w.Header().Set("Cache-Control", "no-store")
		var v core.FrontendFileSourceCommand
		if !decodeFrontendTLS(w, r, &v) {
			return
		}
		out, e := s.gateway.ManageFrontendFileSource(p, v)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, out)
	case "/api/http/tls/manual-custody":
		w.Header().Set("Cache-Control", "no-store")
		var v frontendManualCustodyInput
		if !decodeFrontendTLS(w, r, &v) {
			return
		}
		raw := []byte(v.KeyPEM)
		v.KeyPEM = ""
		defer clear(raw)
		out, e := s.gateway.ManageFrontendManualCustody(p, core.FrontendManualCustodyCommand{Action: v.Action, Listen: v.Listen, Version: v.Version, Review: v.Review, Confirm: v.Confirm}, raw)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, out)
	case "/api/http/tls/compose-pair-mapping":
		w.Header().Set("Cache-Control", "no-store")
		var v core.ComposeMappingCommand
		if !decodeFrontendTLS(w, r, &v) {
			return
		}
		out, err := s.gateway.ManageComposePairMapping(p, v)
		if err != nil {
			s.err(w, err)
			return
		}
		write(w, 200, out)
	case "/api/http/tls/pair-renewal":
		var v core.FrontendPairRenewalCommand
		if !decodeFrontendTLS(w, r, &v) {
			return
		}
		status, e := s.gateway.SetFrontendPairRenewal(p, v)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, status)
	case "/api/http/tls/material":
		var v struct {
			Certificate string `json:"certificate"`
			Version     uint64 `json:"version"`
			KeyPEM      string `json:"keyPEM"`
		}
		if !decodeFrontendTLS(w, r, &v) {
			return
		}
		raw := []byte(v.KeyPEM)
		v.KeyPEM = ""
		defer clear(raw)
		material, e := s.gateway.StageFrontendTLSMaterial(p, v.Certificate, v.Version, raw)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, material)
	case "/api/http/tls/preview":
		var v core.FrontendTLSDraft
		if !decodeFrontendTLS(w, r, &v) {
			return
		}
		plan, e := s.gateway.PreviewFrontendTLS(p, v)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, plan)
	case "/api/http/tls/execute":
		var v struct {
			PlanID  string `json:"planId"`
			Key     string `json:"key"`
			Confirm bool   `json:"confirm"`
		}
		if !decodeFrontendTLS(w, r, &v) {
			return
		}
		if !v.Confirm {
			problem(w, 400, "confirmation_required")
			return
		}
		job, e := s.gateway.ExecuteFrontendTLS(p, v.PlanID, v.Key)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, job)
	case "/api/http/tls/cancel":
		var v struct {
			PlanID string `json:"planId"`
		}
		if !decodeFrontendTLS(w, r, &v) {
			return
		}
		if e := s.gateway.CancelFrontendTLS(p, v.PlanID); e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, map[string]bool{"previewCancelled": true})
	case "/api/http/tls/receipt":
		var v struct {
			JobID string `json:"jobId"`
		}
		if !decodeFrontendTLS(w, r, &v) {
			return
		}
		job, e := s.gateway.ReadFrontendTLSReceipt(p, v.JobID)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, job)
	default:
		problem(w, 404, "not_found")
	}
}

func (s *Server) frontendTLSManagedReceiver(w http.ResponseWriter, r *http.Request, p core.Principal, frontend bool) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case "GET":
		out, e := s.gateway.ReadManagedTLSReceiverTarget(p, frontend)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, out)
	case "POST":
		var in core.ManagedTLSReceiverRequest
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		out, e := s.gateway.ManageTLSReceiverTarget(r.Context(), p, in, frontend)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, out)
	default:
		problem(w, 405, "method")
	}
}

func (s *Server) frontendTLSManagedSender(w http.ResponseWriter, r *http.Request, p core.Principal) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case "GET":
		out, e := s.gateway.ReadManagedTLSSender(p)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, out)
	case "POST":
		var in core.ManagedTLSSenderRequest
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		out, e := s.gateway.ManageTLSSender(r.Context(), p, in)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, out)
	default:
		problem(w, 405, "method")
	}
}

func (s *Server) composePairRenewal(w http.ResponseWriter, r *http.Request, p core.Principal) {
	w.Header().Set("Cache-Control", "no-store")
	if r.TLS == nil || r.Host != s.host || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" ||
		r.Method == "POST" && (len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != s.origin) {
		problem(w, 403, "origin_denied")
		return
	}
	switch r.Method {
	case "GET":
		out, e := s.gateway.ReadComposePairRenewal(p)
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, out)
	case "POST":
		var in core.ComposePairRenewalRequest
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		out, e := s.gateway.ManageComposePairRenewal(p, in)
		in.Profile = ""
		if e != nil {
			s.err(w, e)
			return
		}
		write(w, 200, out)
	default:
		problem(w, 405, "method")
	}
}
