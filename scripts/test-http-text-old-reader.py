#!/usr/bin/env python3
"""Run the exact original reader on disposable copies of candidate fixtures.

No network, checkout/reset, source edits, dependency installation, or custody
changes. Text-only refusal is not complete private-tree/native qualification.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile

ORIGINAL = "67e72b7da14ee5382225b7806a683af6d9ea9cec"
INJECTION = "internal/core/http_text_old_reader_qualification_test.go"
TEST = r'''package core
import (
 "encoding/json"
 "net"
 "os"
 "path/filepath"
 "testing"
 "time"
)
func TestHTTPTextExactOriginalReaderRefusal(t *testing.T) {
 root := os.Getenv("HAPPY_OLD_READER_DATA")
 entries, err := os.ReadDir(root); if err != nil || len(entries)==0 {t.Fatal("fixture directory",err)}
 for _, entry := range entries {if !entry.IsDir() {continue};t.Run(entry.Name(),func(t *testing.T){
  path:=filepath.Join(root,entry.Name(),"state.json");raw,err:=os.ReadFile(path);if err!=nil {t.Fatal(err)}
  var envelope struct {Schema int `json:"schema"`;Services []struct {Listen string `json:"listen"`;Enabled bool `json:"enabled"`} `json:"services"`}
  if err=json.Unmarshal(raw,&envelope);err!=nil || envelope.Schema!=20 {t.Fatal("expected codec-produced schema20",err)}
  if _,err=load(path);err==nil {t.Fatal("original load adopted schema20")} else {t.Log("load refusal:",err)}
  if _,err=localDecodeState(raw);err==nil {t.Fatal("original recovery decoder adopted schema20")} else {t.Log("local decode refusal:",err)}
  g,err:=Open(path);if g!=nil {g.Close()};if err==nil {t.Fatal("original startup adopted schema20")}
  for _,s:=range envelope.Services {if !s.Enabled {continue};c,e:=net.DialTimeout("tcp4",s.Listen,50*time.Millisecond);if e==nil {c.Close();t.Fatal("refused old startup left a listener")}}
 })}
}
'''

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def manifest(root):
    result = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError("symlink input is not an immutable fixture/source")
        if path.is_file():
            result[str(path.relative_to(root))] = {"sha256": digest(path), "mode": path.stat().st_mode & 0o777}
        elif path.is_dir():
            result[str(path.relative_to(root)) + "/"] = {"mode": path.stat().st_mode & 0o777}
        else:
            raise ValueError("unsupported special input")
    return result

def extract_original(archive, target):
    with tarfile.open(archive, "r:") as source:
        if source.pax_headers.get("comment") != ORIGINAL:
            raise ValueError("archive is not the exact original Git commit")
        members = source.getmembers()
        seen = set()
        for member in members:
            path = Path(member.name)
            if path.is_absolute() or ".." in path.parts or member.name in seen or not (member.isfile() or member.isdir()):
                raise ValueError("unsafe or duplicate archive member")
            seen.add(member.name)
        if INJECTION in seen or "internal/core/store.go" not in seen or "go.mod" not in seen:
            raise ValueError("unexpected original source layout")
        target.mkdir()
        for member in members:
            path = target / member.name
            if member.isdir():
                path.mkdir(parents=True, exist_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                with source.extractfile(member) as src, path.open("xb") as dst:
                    shutil.copyfileobj(src, dst)
                path.chmod(member.mode & 0o777)

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source-archive", "data-directory", "sdk", "module-cache", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--warm-cache", type=Path)
    args = parser.parse_args(argv)
    archive, data, sdk, cache, output = (p.resolve() for p in (args.source_archive, args.data_directory, args.sdk, args.module_cache, args.output))
    if output.exists() or any(output == p or p in output.parents or output in p.parents for p in (archive, data, sdk, cache)):
        raise ValueError("output must be a new directory separate from inputs")
    if not any(p.is_file() for p in data.glob("*/state.json")):
        raise ValueError("no candidate codec fixture supplied")
    archive_hash, input_manifest = digest(archive), manifest(data)
    output.mkdir(parents=True)
    source = output / "original-source"
    extract_original(archive, source)
    original_manifest = manifest(source)
    (source / INJECTION).write_text(TEST)
    copied = output / "fixture-copies"
    shutil.copytree(data, copied)
    fixture_before = manifest(copied)
    env = os.environ.copy()
    for key, subdir in (("HOME", "home"), ("XDG_CONFIG_HOME", "config"), ("GOPATH", "gopath"), ("GOCACHE", "gocache"), ("TMPDIR", "tmp")):
        path = output / subdir
        path.mkdir()
        env[key] = str(path)
    if args.warm_cache:
        shutil.copytree(args.warm_cache, Path(env["GOCACHE"]), dirs_exist_ok=True)
    env.update(GOTMPDIR=env["TMPDIR"], GOENV="off", GOTOOLCHAIN="local", GOPROXY="off", GOSUMDB="off", GOMAXPROCS="2", GOMODCACHE=str(cache), HAPPY_OLD_READER_DATA=str(copied))
    go = sdk / "bin/go"
    subprocess.run([str(go), "telemetry", "off"], env=env, check=True)
    mode = subprocess.check_output([str(go), "env", "GOTELEMETRY"], env=env, text=True).strip()
    if mode != "off":
        raise ValueError("effective Go telemetry must be off")
    binary = output / "old-core.test"
    commands = [["nice", "-n", "10", str(go), "test", "-p=1", "-race", "-c", "-o", str(binary), "./internal/core"], ["nice", "-n", "10", str(binary), "-test.run=^TestHTTPTextExactOriginalReaderRefusal$", "-test.count=1", "-test.timeout=2m", "-test.v"]]
    results = []
    try:
        for i, command in enumerate(commands):
            with (output / f"command-{i}.log").open("w") as log:
                result = subprocess.run(command, cwd=source, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=600)
            results.append(result.returncode)
            if result.returncode:
                break
    finally:
        after = manifest(source)
        after.pop(INJECTION, None)
        report = {"scope": "exact original reader refusal on supplied codec fixtures; no native custody claim", "original_commit": ORIGINAL, "archive_sha256": archive_hash, "source_manifest": original_manifest, "injected_test_sha256": digest(source / INJECTION), "go_sha256": digest(go), "binary_sha256": digest(binary) if binary.exists() else None, "commands": commands, "exit_codes": results, "telemetry": mode, "fixture_before": fixture_before, "fixture_after": manifest(copied), "input_unchanged": digest(archive) == archive_hash and manifest(data) == input_manifest, "original_source_unchanged": original_manifest == after}
        (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    if results != [0, 0] or not report["input_unchanged"] or not report["original_source_unchanged"] or report["fixture_before"] != report["fixture_after"]:
        raise RuntimeError("old reader proof failed; inspect report/logs")
    print(json.dumps({"original_commit": ORIGINAL, "result": "PASS", "report": str(output / "report.json")}))

if __name__ == "__main__":
    main()
