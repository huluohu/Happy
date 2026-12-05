package core

// HTTPTransferPolicy is the public bounded HTTP/1 proxy profile. A nil policy
// preserves legacy transport behavior; these values alone grant no runtime lease.
type HTTPTransferPolicy struct {
	Version               string `json:"version"`
	TotalSeconds          int    `json:"totalSeconds"`
	UploadSeconds         int    `json:"uploadSeconds"`
	ResponseHeaderSeconds int    `json:"responseHeaderSeconds"`
}

func (p *HTTPTransferPolicy) UnmarshalJSON(raw []byte) error {
	type plain HTTPTransferPolicy
	var value plain
	if e := strictObject(raw, map[string]bool{"version": true, "totalSeconds": true, "uploadSeconds": true, "responseHeaderSeconds": true}, &value); e != nil {
		return e
	}
	// Decode into a fresh value so omitted/null fields cannot inherit a previous
	// policy. Every required value is nonzero under this version's bounds.
	policy := HTTPTransferPolicy(value)
	if e := validateHTTPTransfer(Spec{Kind: "http", HTTPTransfer: &policy}); e != nil {
		return e
	}
	*p = policy
	return nil
}

func copyHTTPTransfer(p *HTTPTransferPolicy) *HTTPTransferPolicy {
	if p == nil {
		return nil
	}
	out := *p
	return &out
}

func validateHTTPTransfer(s Spec) error {
	p := s.HTTPTransfer
	if p == nil {
		return nil
	}
	if s.Kind != "http" || httpAction(s) != "proxy" || p.Version != "bounded-v1" ||
		p.TotalSeconds < 5 || p.TotalSeconds > 900 ||
		p.UploadSeconds < 1 || p.UploadSeconds > 900 || p.UploadSeconds > p.TotalSeconds ||
		p.ResponseHeaderSeconds < 1 || p.ResponseHeaderSeconds > 120 || p.ResponseHeaderSeconds > p.TotalSeconds {
		return fail("http_transfer_policy_invalid")
	}
	return nil
}

func httpTransferEqual(a, b *HTTPTransferPolicy) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func stateHasHTTPTransfer(s diskState) bool {
	for _, services := range stateFeatureServices(s) {
		for _, service := range services {
			if service.HTTPTransfer != nil {
				return true
			}
		}
	}
	return false
}
