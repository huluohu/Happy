package main

import (
	"flag"
	"io"
	"runtime"
	"testing"
)

func TestCloudStartupAdmissionChoosesOnlyExplicitNativeSnapshot(t *testing.T) {
	const model = "gpt-5.4-mini-2026-03-17"
	good := []string{"-cloud-ai-provider=openai", "-cloud-ai-model=" + model, "-cloud-ai-credential-fd=31"}
	for _, tc := range []struct {
		name   string
		argv   []string
		listen string
		want   bool
	}{
		{"off", nil, "127.0.0.1:16666", false},
		{"exact", good, "127.0.0.1:16666", runtime.GOOS == "linux"},
		{"missing", good[:2], "127.0.0.1:16666", false},
		{"wrong model", []string{good[0], "-cloud-ai-model=other", good[2]}, "127.0.0.1:16666", false},
		{"invalid fd", []string{good[0], good[1], "-cloud-ai-credential-fd=2"}, "127.0.0.1:16666", false},
		{"not canonical fd", []string{good[0], good[1], "-cloud-ai-credential-fd=031"}, "127.0.0.1:16666", false},
		{"container", append(append([]string{}, good...), "-container-bind=0.0.0.0"), "127.0.0.1:16666", false},
		{"other target", good, "localhost:16666", false},
		{"local fallback", append(append([]string{}, good...), "-local-ai-engine=/unused"), "127.0.0.1:16666", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := flag.NewFlagSet("happy", flag.ContinueOnError)
			f.SetOutput(io.Discard)
			config := registerCloudInferenceFlags(f)
			f.String("container-bind", "", "")
			f.String("local-ai-engine", "", "")
			if e := f.Parse(tc.argv); e != nil {
				t.Fatal(e)
			}
			fd, ok := config.nativeFD(f, tc.listen)
			if ok != tc.want || ok && fd != 31 {
				t.Fatalf("unexpected admission, fd=%d enabled=%t", fd, ok)
			}
		})
	}
}
