package native

import (
	"bytes"
	"errors"
	"reflect"
	"strconv"
	"strings"
)

// systemd show's exec-command projection is parsed as a closed record; status
// metadata is never executed. Unknown serialization on a target fails closed.
const definitionProperties = "NeedDaemonReload,Type,User,Group,DynamicUser,SupplementaryGroups,WorkingDirectory,Restart,KillMode,SendSIGKILL,UMask,LimitCORE,Environment,EnvironmentFiles,ExecStart,ExecStartPre"

func validateLoadedDefinition(raw []byte, r Release, o Owner) error {
	return validateLoadedDefinitionWithTypedEnvironmentFiles(raw, r, o, nil)
}

func validateLoadedDefinitionWithTypedEnvironmentFiles(raw []byte, r Release, o Owner, typed func() ([]byte, error)) error {
	var proof func() error
	if typed != nil {
		proof = func() error {
			raw, err := typed()
			if err != nil {
				return err
			}
			if !bytes.Equal(raw, []byte("a(sb) 0\n")) {
				return errors.New("manager_environment_files_not_proven_empty")
			}
			return nil
		}
	}
	return validateLoadedDefinitionWithFixedCommands(raw, o, strings.Join(serviceArguments(r), " "), r.Directory+"/happy-native service-check", proof)
}

func validateLoadedDefinitionWithFixedCommands(raw []byte, o Owner, start, precheck string, typed func() error) error {
	if len(raw) > 64<<10 || strings.ContainsAny(string(raw), "\x00\r") {
		return errors.New("manager_definition_invalid")
	}
	values := map[string]string{}
	allowed := map[string]bool{}
	for _, name := range strings.Split(definitionProperties, ",") {
		allowed[name] = true
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		v := strings.SplitN(line, "=", 2)
		if len(v) != 2 || !allowed[v[0]] {
			return errors.New("manager_definition_unknown")
		}
		if _, ok := values[v[0]]; ok {
			return errors.New("manager_definition_duplicate")
		}
		values[v[0]] = v[1]
	}
	_, filesReported := values["EnvironmentFiles"]
	if len(values) != len(allowed) && (filesReported || len(values) != len(allowed)-1 || typed == nil) {
		return errors.New("manager_definition_missing")
	}
	expected := map[string]string{"NeedDaemonReload": "no", "Type": "exec", "User": strconv.FormatUint(uint64(o.UID), 10), "Group": strconv.FormatUint(uint64(o.GID), 10), "DynamicUser": "no", "SupplementaryGroups": "", "WorkingDirectory": "/var/lib/happy", "Restart": "no", "KillMode": "control-group", "SendSIGKILL": "no", "UMask": "0077", "LimitCORE": "0", "Environment": "", "EnvironmentFiles": ""}
	for name, want := range expected {
		if values[name] != want {
			return errors.New("manager_definition_mismatch")
		}
	}
	for name, argv := range map[string]string{"ExecStart": start, "ExecStartPre": precheck} {
		text := values[name]
		if !strings.HasPrefix(text, "{ ") || !strings.HasSuffix(text, " }") {
			return errors.New("manager_exec_invalid")
		}
		fields := strings.Split(strings.TrimSuffix(strings.TrimPrefix(text, "{ "), " }"), " ; ")
		if len(fields) != 8 {
			return errors.New("manager_exec_fields")
		}
		parsed := map[string]string{}
		for _, field := range fields {
			kv := strings.SplitN(field, "=", 2)
			if len(kv) != 2 {
				return errors.New("manager_exec_invalid")
			}
			if _, ok := parsed[kv[0]]; ok {
				return errors.New("manager_exec_duplicate")
			}
			parsed[kv[0]] = kv[1]
		}
		for _, key := range []string{"path", "argv[]", "ignore_errors", "start_time", "stop_time", "pid", "code", "status"} {
			if _, ok := parsed[key]; !ok {
				return errors.New("manager_exec_missing")
			}
		}
		if parsed["path"] != strings.Fields(argv)[0] || parsed["argv[]"] != argv || parsed["ignore_errors"] != "no" {
			return errors.New("manager_exec_mismatch")
		}
		if _, e := strconv.ParseUint(parsed["pid"], 10, 32); e != nil {
			return errors.New("manager_exec_pid_invalid")
		}
	}
	// systemctl v255 prints rows only for nonempty EnvironmentFiles.
	// An omitted row alone never authorizes execution. The fixed unit's
	// lossless D-Bus value must positively be the empty array of tuples.
	if !filesReported {
		if err := typed(); err != nil {
			return err
		}
	}
	return nil
}

func systemdBusOwner(raw []byte) (string, error) {
	s, ok := strings.CutPrefix(string(raw), "s \":")
	s, end := strings.CutSuffix(s, "\"\n")
	major, minor, dot := strings.Cut(s, ".")
	decimal := func(v string) bool {
		if len(v) == 0 || len(v) > 20 {
			return false
		}
		for i := range v {
			if v[i] < '0' || v[i] > '9' {
				return false
			}
		}
		return true
	}
	if !ok || !end || !dot || !decimal(major) || !decimal(minor) {
		return "", errors.New("manager_bus_owner_invalid")
	}
	return ":" + s, nil
}

type managerDefinitionStamp struct {
	owner      string
	definition []byte
	unit       UnitSnapshot
	file       ObjectIdentity
}

func verifyStableDefinitionStamp(before, after managerDefinitionStamp) error {
	if before.owner != after.owner || before.file != after.file ||
		!bytes.Equal(before.definition, after.definition) || !reflect.DeepEqual(before.unit, after.unit) {
		return errors.New("manager_environment_files_observation_changed")
	}
	return nil
}
