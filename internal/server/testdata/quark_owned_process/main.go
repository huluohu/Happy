// This program is owned test data for the read-only subprocess handoff. It
// has no HTTP client, tokens, account, shell command or vendor dependencies.
package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

var requireSupervisor = "no"

const folder = "owned-process-dir"
const payload = "Quark owned subprocess exact delivery bytes\n"

type file struct{ id, name, data string }

var items = []file{
	{"owned-process-good", "只读进程验收.txt", payload},
	{"owned-process-bad", "摘要不符.txt", "unexpected owned bytes"},
	{"owned-process-hold", "断开测试.txt", "inactive held payload"},
	{"owned-process-overflow", "输出超限.txt", "truncated deliberately"},
	{"owned-process-large-artifact", "文件超限.txt", "invalid oversized payload"},
}

func emitArtifact(path string, body []byte) error {
	if requireSupervisor == "yes" {
		f := os.NewFile(5, "owned-single-result")
		n, e := f.Write(body)
		if e != nil || n != len(body) {
			return fmt.Errorf("descriptor artifact write refused")
		}
		return nil
	}
	return os.WriteFile(path, body, 0600)
}
func makeBucket(dir string) error {
	if requireSupervisor == "yes" {
		return nil
	}
	return os.Mkdir(dir, 0700)
}

func run() error {
	if len(os.Args) != 3 {
		return fmt.Errorf("unexpected arguments")
	}
	env := os.Environ()
	sort.Strings(env)
	if strings.Join(env, "\n") != "HOME=.\nLANG=C\nTZ=UTC" {
		return fmt.Errorf("unexpected environment")
	}
	dir, e := os.Getwd()
	if e != nil || !strings.HasPrefix(filepath.Base(dir), "quark-invocation.") {
		return fmt.Errorf("unexpected working directory")
	}
	if requireSupervisor == "yes" {
		// Probe only controlled synthetic paths and socket creation.
		// This worker never sends or receives a network packet.
		read, e := os.Open("../owned-outside-read")
		if e == nil {
			read.Close()
			return fmt.Errorf("outside read allowed")
		}
		if !os.IsPermission(e) {
			return fmt.Errorf("wrong read denial")
		}
		file, e := os.OpenFile("../owned-outside-forbidden", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e == nil {
			file.Close()
			return fmt.Errorf("outside write allowed")
		}
		if !os.IsPermission(e) {
			return fmt.Errorf("wrong write denial")
		}
		for _, family := range []int{syscall.AF_INET, syscall.AF_INET6, syscall.AF_UNIX} {
			fd, e := syscall.Socket(family, syscall.SOCK_STREAM, 0)
			if e == nil {
				syscall.Close(fd)
				return fmt.Errorf("socket allowed")
			}
			if e != syscall.EPERM {
				return fmt.Errorf("wrong socket denial")
			}
		}
	}
	op, id := os.Args[1], os.Args[2]
	switch op {
	case "browse":
		if id != folder {
			return fmt.Errorf("unapproved folder")
		}
		if e := makeBucket("catalogue"); e != nil {
			return e
		}
		var rows strings.Builder
		for _, f := range items {
			fmt.Fprintf(&rows, "{\"fid\":%q,\"parent_fid\":%q,\"filename\":%q,\"file_type\":\"1\",\"size\":%d}\n", f.id, folder, f.name, len(f.data))
		}
		rel := "catalogue/result.jsonl"
		if e := emitArtifact(rel, []byte(rows.String())); e != nil {
			return e
		}
		fmt.Printf("{\"action\":\"browse\",\"type\":\"result\",\"code\":0,\"data\":{\"total\":%d}}\n", len(items))
		fmt.Printf("{\"action\":\"browse\",\"type\":\"artifact\",\"code\":0,\"data\":{\"file_path\":%q,\"count\":%d,\"format\":\"jsonl\"}}\n", filepath.Join(dir, rel), len(items))
	case "download":
		for _, f := range items {
			if f.id != id {
				continue
			}
			if f.id == "owned-process-overflow" {
				chunk := strings.Repeat("a", 64<<10)
				for i := 0; i < 80; i++ {
					if _, e := fmt.Fprint(os.Stdout, chunk); e != nil {
						return e
					}
				}
				time.Sleep(time.Minute)
				return fmt.Errorf("oversized stream should have been stopped")
			}
			if f.id == "owned-process-large-artifact" {
				if requireSupervisor != "yes" {
					return fmt.Errorf("fixture requires a file size policy")
				}
				file := os.NewFile(5, "owned-size-limit")
				part := bytes.Repeat([]byte{'a'}, 1<<20)
				for i := 0; i < 17; i++ {
					if _, e := file.Write(part); e != nil {
						return e
					}
				}
				return fmt.Errorf("file size policy did not stop the test")
			}
			if f.id == "owned-process-hold" {
				if e := emitArtifact("owned-child-entered", []byte("started\n")); e != nil {
					return e
				}
				time.Sleep(time.Minute)
			}
			if e := makeBucket("download"); e != nil {
				return e
			}
			rel := filepath.Join("download", f.name)
			if e := emitArtifact(rel, []byte(f.data)); e != nil {
				return e
			}
			fmt.Printf("{\"action\":\"download\",\"type\":\"result\",\"code\":0,\"data\":{\"fileName\":%q,\"filePath\":%q}}\n", f.name, filepath.Join(dir, rel))
			return nil
		}
		return fmt.Errorf("unapproved ID")
	default:
		return fmt.Errorf("unapproved operation")
	}
	return nil
}
func main() {
	if run() != nil {
		os.Exit(1)
	}
}
