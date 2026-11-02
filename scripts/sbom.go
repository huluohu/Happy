//go:build ignore

// Generates a scoped CycloneDX inventory from a compiled Go binary's build info.
// It is an inventory, not a vulnerability scan or a licence conclusion.
package main

import (
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 2 {
		panic("usage: go run scripts/sbom.go BINARY")
	}
	b, e := buildinfo.ReadFile(os.Args[1])
	if e != nil {
		panic(e)
	}
	components := []map[string]string{{"type": "application", "name": b.Main.Path, "version": b.Main.Version}, {"type": "framework", "name": "Go standard library and runtime", "version": b.GoVersion}}
	for _, d := range b.Deps {
		if d.Replace != nil {
			d = d.Replace
		}
		components = append(components, map[string]string{"type": "library", "name": d.Path, "version": d.Version, "purl": "pkg:golang/" + d.Path + "@" + d.Version})
	}
	out := map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components}
	bytes, e := json.MarshalIndent(out, "", "  ")
	if e != nil {
		panic(e)
	}
	fmt.Println(string(bytes))
}
