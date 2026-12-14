package native

import (
	_ "embed"
	"path"
)

// HTTPS is a separate fresh-only ABI2 identity, never a host auto-detection
// or a change to the regular release's approved argv.
const (
	restartHTTPSInventory = "happy-native-restart-https-inventory-v2"
	restartHTTPSManifest  = "happy-native-linux-https-v2"
	restartHTTPSCLI       = "happy-native-restart-https-v2"
	httpsOrigin           = "https://" + managementAddress
)

//go:embed assets/happy-https.service.in
var httpsTemplate string

func releaseTemplate(m Manifest) string {
	if m.CLIProfile == restartHTTPSCLI {
		return httpsTemplate
	}
	return unitTemplate
}

// Called on a verified release by both the manager and process readers.
func serviceArguments(r Release) []string {
	data := ProductionPaths().Data
	args := []string{path.Join(r.Directory, "happy"), "-listen", managementAddress, "-data", data, "-password-policy", path.Join(data, "password-policy.json")}
	if r.Manifest.CLIProfile == restartHTTPSCLI {
		args = append(args, "--management-origin", httpsOrigin, "--management-tls-input", path.Join(data, "management-tls.json"), "--management-trust-ca")
	}
	return args
}

func healthArguments(r Release) []string {
	if r.Manifest.CLIProfile == restartHTTPSCLI {
		return []string{"--native-https-health-v2"}
	}
	return []string{"-healthcheck", "-listen", managementAddress}
}
