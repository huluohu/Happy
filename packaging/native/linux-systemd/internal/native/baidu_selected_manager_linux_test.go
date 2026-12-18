package native

import (
	"fmt"
	"strings"
	"testing"
)

func TestBaiduSelectedLoadedCommandsAreNeverOrdinary(t *testing.T) {
	r, _ := httpsProfileFixture()
	o := goodOwner()
	helper := r.Directory + "/happy-native"
	cmd := func(name, argv string) string {
		return name + "={ path=" + strings.Fields(argv)[0] + " ; argv[]=" + argv + " ; ignore_errors=no ; start_time=unset ; stop_time=unset ; pid=0 ; code=(null) ; status=0/0 }\n"
	}
	definition := fmt.Sprintf("NeedDaemonReload=no\nType=exec\nUser=%d\nGroup=%d\nDynamicUser=no\nSupplementaryGroups=\nWorkingDirectory=/var/lib/happy\nRestart=no\nKillMode=control-group\nSendSIGKILL=no\nUMask=0077\nLimitCORE=0\nEnvironment=\n", o.UID, o.GID)
	managed := definition + cmd("ExecStart", r.Directory+"/happy baidu-managed-start") + cmd("ExecStartPre", helper+" baidu-managed-service-check")
	normal := definition + cmd("ExecStart", strings.Join(serviceArguments(r), " ")) + cmd("ExecStartPre", helper+" service-check") + "EnvironmentFiles=\n"
	typed := func() bool { return true } // positive decoded test property only
	if err := checkBaiduSelectedCommands([]byte(managed), r, o, typed); err != nil {
		t.Fatal("exact selected command projection rejected", err)
	}
	if err := validateLoadedDefinition([]byte(normal), r, o); err != nil {
		t.Fatal("ordinary HTTPS projection no longer accepted", err)
	}
	for name, parse := range map[string]func() error{
		"ordinary decoder refuses managed argv": func() error { return validateLoadedDefinition([]byte(managed+"EnvironmentFiles=\n"), r, o) },
		"managed decoder refuses ordinary argv": func() error { return checkBaiduSelectedCommands([]byte(normal), r, o, typed) },
		"missing typed env proof":               func() error { return checkBaiduSelectedCommands([]byte(managed), r, o, nil) },
		"empty env not independently proved":    func() error { return checkBaiduSelectedCommands([]byte(managed), r, o, func() bool { return false }) },
		"wrong helper argv": func() error {
			return checkBaiduSelectedCommands([]byte(strings.Replace(managed, "baidu-managed-start", "baidu-managed-start --config=/other", 1)), r, o, typed)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if parse() == nil {
				t.Fatal("unreviewed loaded commands admitted")
			}
		})
	}
}
