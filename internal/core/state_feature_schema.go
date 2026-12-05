package core

// rebuild-v1 is a new format, not an adapter for the lost schema13–15.
const rebuildFeatureSchema = 16

// Explicit transfer authority must never be silently dropped by schema16 readers.
const httpTransferSchema = 17

// Strict Spec decoding in the verified d9392ad reader rejects gRPC at schema20.
const grpcFeatureSchema = 20

func hasGRPCServices(services []Spec) bool {
	for _, s := range services {
		if s.Kind == "grpc" || s.GRPC != nil {
			return true
		}
	}
	return false
}

func supportedStateSchema(n int) bool {
	return n == autoDNSSchema || n == cloudflareDNSSchema || n == mcpGrantAuditSchema || n >= 1 && n <= 12 || n == rebuildFeatureSchema || n == httpTransferSchema || n == wolFeatureSchema || n == privateFilesSchema || n == httpTextFeatureSchema || n == oidcFeatureSchema || n == dlnaFeatureSchema || n == rcloneFeatureSchema || n == webdavFeatureSchema || n == wafFeatureSchema || n == ftpFeatureSchema || n == passkeyFeatureSchema || n == terminalFeatureSchema || n == deviceIdentitySchema || n == cloudflaredFeatureSchema || n == dockerFeatureSchema
}
func enrolledStateSchema(n int) bool { return supportedStateSchema(n) && n >= 3 }
func tlsStateSchema(n int) bool      { return supportedStateSchema(n) && n >= 4 }
func stateFeatureServices(s diskState) [][]Spec {
	out := [][]Spec{s.Services}
	for _, snapshot := range s.Snapshots {
		out = append(out, snapshot.Services)
	}
	return out
}
func hasRebuildFeatures(services []Spec) bool {
	for _, s := range services {
		if s.Kind == "grpc" || s.GRPC != nil || s.HTTPAuth != nil || s.StaticPolicy != nil || s.HTTPTransfer != nil || isHTTPText(s) || s.HTTPText != nil || integratedStatic(s) {
			return true
		}
		if s.Kind == "static" {
			for _, other := range services {
				if other.Name != s.Name && isHTTPService(other) && other.Listen == s.Listen {
					return true
				}
			}
		}
	}
	return false
}
func validateStateFeatureSchema(s diskState) error {
	if e := validateAutoDNSState(s); e != nil {
		return e
	}
	if e := validateCloudflareDNSFeatureState(s); e != nil {
		return e
	}
	if e := validateMCPGrantState(s); e != nil {
		return e
	}
	if e := validateDeviceIdentityState(s); e != nil {
		return e
	}
	if e := validateCloudflaredState(s); e != nil {
		return e
	}
	if e := validateDockerState(s); e != nil {
		return e
	}
	if e := validateTerminalState(s); e != nil {
		return e
	}
	if e := validatePasskeyState(s); e != nil {
		return e
	}
	if e := validateFTPState(s); e != nil {
		return e
	}
	if e := validateWAFState(s); e != nil {
		return e
	}
	if e := validateOIDCState(s); e != nil {
		return e
	}
	if e := validateDLNAState(s); e != nil {
		return e
	}
	if e := validateRcloneState(s); e != nil {
		return e
	}
	if e := validateWebDAVState(s); e != nil {
		return e
	}
	if e := validatePrivateFilesState(s); e != nil {
		return e
	}
	if e := validateWOLState(s); e != nil {
		return e
	}
	if s.Schema >= 13 && s.Schema <= 15 {
		return fail("historical_auth_format_unverified")
	}
	if !supportedStateSchema(s.Schema) {
		return fail("unsupported_schema")
	}
	if s.Schema < httpTextFeatureSchema && stateHasHTTPText(s) {
		return fail("feature_schema_invalid")
	}
	if s.Schema < httpTransferSchema && stateHasHTTPTransfer(s) {
		return fail("feature_schema_invalid")
	}
	for _, services := range stateFeatureServices(s) {
		if s.Schema < rebuildFeatureSchema && hasRebuildFeatures(services) {
			return fail("feature_schema_invalid")
		}
		for _, v := range services {
			if v.Kind == "grpc" || v.GRPC != nil {
				if s.Schema < grpcFeatureSchema {
					return fail("feature_schema_invalid")
				}
				if s.Identity == nil {
					return fail("identity_uninitialized")
				}
				if e := validateGRPCSpec(v); e != nil {
					return e
				}
			}
			if e := validateHTTPText(v); e != nil {
				return e
			}
			if e := validateHTTPTransfer(v); e != nil {
				return e
			}
			if e := validateBusinessAuthPolicy(v); e != nil {
				return e
			}
			if e := validateStaticSitePolicy(v); e != nil {
				return e
			}
		}
	}
	return nil
}
func raiseStateFeatureSchema(s *diskState) {
	if s.DeviceAuthorizations != nil && supportedStateSchema(s.Schema) && s.Schema < deviceIdentitySchema {
		s.Schema = deviceIdentitySchema
	}
	// Never reinterpret an unsupported historical format.
	if !supportedStateSchema(s.Schema) {
		return
	}
	if s.AutoDNS != nil && s.Schema < autoDNSSchema {
		s.Schema = autoDNSSchema
	}
	if stateHasCloudflareDNS(*s) && s.Schema < cloudflareDNSSchema {
		s.Schema = cloudflareDNSSchema
	}

	if s.Cloudflared != nil && s.Schema < cloudflaredFeatureSchema {
		s.Schema = cloudflaredFeatureSchema
	}
	if s.Docker != nil && s.Schema < dockerFeatureSchema {
		s.Schema = dockerFeatureSchema
	}
	if s.Terminal != nil && s.Schema < terminalFeatureSchema {
		s.Schema = terminalFeatureSchema
	}
	if stateHasFTP(*s) && s.Schema < ftpFeatureSchema {
		s.Schema = ftpFeatureSchema
	}
	if len(s.WebDAVResources) > 0 && supportedStateSchema(s.Schema) && s.Schema < webdavFeatureSchema {
		s.Schema = webdavFeatureSchema
	}
	if s.Passkeys != nil && s.Schema < passkeyFeatureSchema {
		s.Schema = passkeyFeatureSchema
	}
	if s.WAF != nil && s.Schema < wafFeatureSchema {
		s.Schema = wafFeatureSchema
	}
	if s.OIDC != nil && s.Schema < oidcFeatureSchema {
		s.Schema = oidcFeatureSchema
	}
	if stateHasDLNA(*s) && s.Schema < dlnaFeatureSchema {
		s.Schema = dlnaFeatureSchema
	}
	if s.Rclone != nil && s.Schema < rcloneFeatureSchema {
		s.Schema = rcloneFeatureSchema
	}
	if s.PrivateFiles != nil && s.Schema < privateFilesSchema {
		s.Schema = privateFilesSchema
	}
	if stateHasHTTPText(*s) && s.Schema < httpTextFeatureSchema {
		s.Schema = httpTextFeatureSchema
	}
	if stateHasWOL(*s) && s.Schema < wolFeatureSchema {
		s.Schema = wolFeatureSchema
	}
	backendDNSSchema(s)
	if stateHasHTTPTransfer(*s) && s.Schema < httpTransferSchema {
		s.Schema = httpTransferSchema
	}
	for _, services := range stateFeatureServices(*s) {
		for _, v := range services {
			if (v.Kind == "grpc" || v.GRPC != nil) && s.Schema < grpcFeatureSchema {
				s.Schema = grpcFeatureSchema
			}
		}
		if hasRebuildFeatures(services) && s.Schema < rebuildFeatureSchema {
			s.Schema = rebuildFeatureSchema
		}
	}
}
func isHTTPService(s Spec) bool {
	return serviceKind(s) == "http" || s.Kind == "static" || s.Kind == "webdav"
}
func integratedStatic(s Spec) bool {
	return s.Kind == "static" && (s.HTTPHost != "" || s.HTTPPathPrefix != "" || s.HTTPStripPrefix || s.HTTPAuth != nil || s.Network != nil || s.FrontendProtocol != "" || s.HTTPPlaintext != nil)
}
