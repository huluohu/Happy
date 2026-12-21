package native

import (
	"encoding/json"
	"errors"
	"slices"
)

const (
	restartInventoryV2        = "happy-native-restart-inventory-v2"
	restartForwardInventoryV2 = "happy-native-forward-inventory-v2"
	restartManifestV2         = "happy-native-linux-v2"
	restartForwardManifestV2  = "happy-native-linux-forward-v2"
	restartCLIV2              = "happy-native-restart-v2"
)

// Separate from the application's own supportedStateSchema. Both the selected
// manifest and the actual product must agree with this adapter's closed set.
var restartSchemasV2 = []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 31, 32, 33, 34, 35, 36}

func selectRestartV2(m *Manifest) {
	m.Format, m.AdapterABI, m.CLIProfile = restartManifestV2, 2, restartCLIV2
	m.StateReadSchemas, m.StateWriteCeiling = slices.Clone(restartSchemasV2), 36
}

func checkProgramIdentity(name string, got binaryMetadata, m Manifest) error {
	if e := checkBinaryIdentity(got, m); e != nil {
		return e
	}
	if m.AdapterABI != 2 {
		return nil
	}
	if !got.CleanGit || got.Revision != m.SourceCommit ||
		!(name == "happy" && got.MainPath == "happy.local/happy/cmd/happy" ||
			name == "happy-native" && got.MainPath == "happy.local/happy/packaging/native/linux-systemd/cmd/happy-native") {
		return errors.New("native_restart_program_identity_mismatch")
	}
	return nil
}

func inspectionArgumentsForRelease(r Release) []string {
	if r.Manifest.AdapterABI == 2 {
		if r.Manifest.CLIProfile == restartHTTPSCLI {
			return []string{"--native-restart-inspect-https-v2"}
		}
		return []string{"--native-restart-inspect-v2"}
	}
	return inspectionArguments()
}

type restartWireV2 struct {
	Profile      string `json:"profile"`
	SourceCommit string `json:"sourceCommit"`
	Result       struct {
		ReadSchemas  []int      `json:"readSchemas"`
		WriteCeiling int        `json:"writeCeiling"`
		Inspection   Inspection `json:"inspection"`
	} `json:"result"`
}

// This local integrity binding only prevents accidental report substitution.
// Authority still comes from the selected, verified executable descriptor.
func restartBinding(r Release, i Inspection) string {
	raw, err := json.Marshal(struct {
		Release Release
		Report  Inspection
	}{r, i})
	if err != nil {
		return ""
	}
	return digest(raw)
}

func parseReleaseInspection(r Release, raw []byte) (Inspection, error) {
	if r.Manifest.AdapterABI != 2 {
		return ParseInspection(raw)
	}
	var wire restartWireV2
	if validateRelease(r) != nil || decodeClosed(raw, 16<<10, &wire) != nil ||
		wire.Profile != r.Manifest.CLIProfile || wire.SourceCommit != r.Manifest.SourceCommit ||
		wire.Result.WriteCeiling != r.Manifest.StateWriteCeiling ||
		!slices.Equal(wire.Result.ReadSchemas, r.Manifest.StateReadSchemas) {
		return Inspection{}, errors.New("native_restart_profile_mismatch")
	}
	out := wire.Result.Inspection
	out.restartBinding = restartBinding(r, out)
	return out, nil
}
