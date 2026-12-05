package main

import (
	"flag"
	"io"
	"testing"
)

func TestLocalAINativeAdmissionDefaultAndExactPairs(t *testing.T) {
	for _, listen := range []string{"127.0.0.1:1024", "127.0.0.1:16666", "127.0.0.1:65535"} {
		t.Run(listen, func(t *testing.T) {
			fs := flag.NewFlagSet("ai", flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			var engine, model localAIPathFlag
			fs.Var(&engine, "local-ai-engine", "")
			fs.Var(&model, "local-ai-model", "")
			if yes, err := admitLocalAI(fs, &engine, &model, listen, false); yes || err != nil {
				t.Fatal("default must not install")
			}
			if err := fs.Parse([]string{"-local-ai-engine=/owned/engine", "-local-ai-model=/owned/model"}); err != nil {
				t.Fatal(err)
			}
			if yes, err := admitLocalAI(fs, &engine, &model, listen, true); !yes || err != nil {
				t.Fatal("valid fixed-asset selection rejected", err)
			}
		})
	}
}
