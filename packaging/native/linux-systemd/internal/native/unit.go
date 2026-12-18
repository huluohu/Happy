package native

import (
	_ "embed"
	"errors"
	"path"
	"strconv"
	"strings"
)

//go:embed assets/happy.service.in
var unitTemplate string

func validateRelease(r Release) error {
	if !validID(r.ID) || !hashPattern.MatchString(r.BinarySHA256) || !hashPattern.MatchString(r.HelperSHA256) || !hashPattern.MatchString(r.ManifestSHA256) {
		return errors.New("release_identity_invalid")
	}
	if r.Directory != path.Join(ProductionPaths().Releases, r.ID+"-"+r.BinarySHA256[:16]) {
		return errors.New("release_directory_invalid")
	}
	if e := validateManifest(r.Manifest); e != nil {
		return e
	}
	if releaseIdentity(manifestRelease(r.Manifest, r.ManifestSHA256, r.Directory)) != releaseIdentity(r) {
		return errors.New("release_manifest_mismatch")
	}
	return nil
}
func RenderUnit(r Release, o Owner) ([]byte, error) {
	if e := validateRelease(r); e != nil {
		return nil, e
	}
	if o.UID == 0 || o.GID == 0 {
		return nil, errors.New("nonroot_service_required")
	}
	return []byte(strings.NewReplacer("{{UID}}", strconv.FormatUint(uint64(o.UID), 10), "{{GID}}", strconv.FormatUint(uint64(o.GID), 10), "{{RELEASE}}", r.Directory).Replace(releaseTemplate(r.Manifest))), nil
}

const unitProperties = "LoadState,ActiveState,SubState,MainPID,ControlGroup,FragmentPath,DropInPaths,UnitFileState,Result,Job,Triggers,TriggeredBy"

func ParseUnitSnapshot(raw []byte) (UnitSnapshot, error) {
	var s UnitSnapshot
	if len(raw) > 64<<10 || strings.ContainsRune(string(raw), 0) {
		return s, errors.New("manager_output_invalid")
	}
	values := map[string]string{}
	allowed := map[string]bool{}
	for _, k := range strings.Split(unitProperties, ",") {
		allowed[k] = true
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		pair := strings.SplitN(line, "=", 2)
		if len(pair) != 2 || !allowed[pair[0]] {
			return s, errors.New("manager_property_unknown")
		}
		if _, ok := values[pair[0]]; ok {
			return s, errors.New("manager_property_duplicate")
		}
		values[pair[0]] = pair[1]
	}
	if len(values) != len(allowed) {
		return s, errors.New("manager_property_missing")
	}
	var e error
	s.MainPID, e = strconv.ParseUint(values["MainPID"], 10, 32)
	if e != nil {
		return s, errors.New("manager_pid_invalid")
	}
	s.LoadState = values["LoadState"]
	s.ActiveState = values["ActiveState"]
	s.SubState = values["SubState"]
	s.ControlGroup = values["ControlGroup"]
	s.FragmentPath = values["FragmentPath"]
	s.DropInPaths = strings.Fields(values["DropInPaths"])
	s.UnitFileState = values["UnitFileState"]
	s.Result = values["Result"]
	s.Job = values["Job"]
	s.Triggers = strings.Fields(values["Triggers"])
	s.TriggeredBy = strings.Fields(values["TriggeredBy"])
	if s.Job != "" {
		if n, e := strconv.ParseUint(s.Job, 10, 32); e != nil || n == 0 {
			return UnitSnapshot{}, errors.New("manager_job_invalid")
		}
	}
	if !oneOf(s.LoadState, "loaded", "not-found", "error", "masked", "bad-setting", "merged", "stub") || !oneOf(s.ActiveState, "active", "inactive", "activating", "deactivating", "failed", "reloading", "maintenance", "refreshing") {
		return UnitSnapshot{}, errors.New("manager_state_unknown")
	}
	if !oneOf(s.SubState, "dead", "condition", "start-pre", "start", "start-post", "running", "exited", "reload", "reload-signal", "reload-notify", "stop", "stop-watchdog", "stop-sigterm", "stop-sigkill", "stop-post", "final-watchdog", "final-sigterm", "final-sigkill", "failed", "auto-restart", "auto-restart-queued", "cleaning") {
		return UnitSnapshot{}, errors.New("manager_substate_invalid")
	}
	if s.ControlGroup != "" && (path.Clean(s.ControlGroup) != s.ControlGroup || !strings.HasPrefix(s.ControlGroup, "/") || strings.ContainsAny(s.ControlGroup, " \t\r\n\\")) {
		return UnitSnapshot{}, errors.New("manager_cgroup_invalid")
	}
	if !oneOf(s.Result, "success", "protocol", "timeout", "exit-code", "signal", "core-dump", "watchdog", "start-limit-hit", "resources", "oom-kill", "exec-condition", "skip-condition") {
		return UnitSnapshot{}, errors.New("manager_result_unknown")
	}
	if !oneOf(s.UnitFileState, "", "enabled", "enabled-runtime", "disabled", "static", "indirect", "linked", "linked-runtime", "masked", "masked-runtime", "generated", "transient", "alias", "bad") {
		return UnitSnapshot{}, errors.New("manager_unit_file_state_unknown")
	}
	if s.FragmentPath != "" && (path.Clean(s.FragmentPath) != s.FragmentPath || !strings.HasPrefix(s.FragmentPath, "/") || strings.ContainsAny(s.FragmentPath, " \t\r\n\\")) {
		return UnitSnapshot{}, errors.New("manager_fragment_path_invalid")
	}
	return s, nil
}
func oneOf(s string, values ...string) bool {
	for _, v := range values {
		if s == v {
			return true
		}
	}
	return false
}
func validateOwnedUnit(s UnitSnapshot) error {
	return validateSelectedUnitState(s, "enabled", "disabled")
}

// An explicitly chosen managed unit has no [Install] target and must never
// acquire a boot association. This is not an allowed ordinary unit state.
func validateBaiduSelectedUnit(s UnitSnapshot) error {
	return validateSelectedUnitState(s, "static")
}

func validateSelectedUnitState(s UnitSnapshot, states ...string) error {
	if s.LoadState != "loaded" || s.FragmentPath != ProductionPaths().Unit || len(s.DropInPaths) > 0 || len(s.Triggers) > 0 || len(s.TriggeredBy) > 0 || !oneOf(s.UnitFileState, states...) {
		return errors.New("unit_not_exclusively_owned")
	}
	return nil
}
func validateStoppedObservation(s HostSnapshot) error { return requireStopped(true, true, s) }

func archivedBootLinkAuthorized(a Activation, r InstallationReceipt, tx Transaction) bool {
	return a.State == "ready" && a.InstallID == r.InstallID && a.TransactionID == tx.ID && tx.GateState == "ready" && oneOf(tx.TerminalStatus, "running_management_ready", "aborted_before_candidate") && tx.Owner == r.Owner && tx.DesiredBoot && tx.SelectedRelease == r.Release
}

func cgroupObservationTarget(group string) (string, error) {
	if group == "" {
		return "/system.slice/happy.service", nil
	}
	if group != "/system.slice/happy.service" {
		return "", errors.New("cgroup_not_owned")
	}
	return group, nil
}

// Manager.Version is the running system manager's GIT_VERSION, not the
// installed systemctl client's --version banner. Only this one key is admitted.
func parseManagerVersion(raw []byte) (uint64, error) {
	s := strings.TrimSuffix(string(raw), "\n")
	if len(raw) > 256 || !strings.HasPrefix(s, "Version=") || strings.ContainsAny(s, "\r\n\x00") {
		return 0, errors.New("manager_version_invalid")
	}
	v := strings.TrimPrefix(s, "Version=")
	i := 0
	for i < len(v) && v[i] >= '0' && v[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, errors.New("manager_version_invalid")
	}
	n, e := strconv.ParseUint(v[:i], 10, 64)
	if e != nil || n < 255 {
		return 0, errors.New("systemd_255_required")
	}
	if i < len(v) {
		if !strings.ContainsRune(".-+~", rune(v[i])) {
			return 0, errors.New("manager_version_invalid")
		}
		for _, c := range v[i:] {
			if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-+~_", c) {
				return 0, errors.New("manager_version_invalid")
			}
		}
	}
	return n, nil
}
