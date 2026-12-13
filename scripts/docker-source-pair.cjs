#!/usr/bin/env node
"use strict";
// Read-only; no build commands. Use a clean, approved checkout and a trusted
// Git binary. No report supplies paths, Git arguments or executable names.
// node scripts/docker-source-pair.cjs manifest REV > "$OUT/happy-source-selection.json"
// pin=$(sha256sum "$OUT/happy-source-selection.json" | cut -d' ' -f1)
// git --no-replace-objects -c tar.umask=0022 archive --format=tar --add-file="$OUT/happy-source-selection.json" REV |
//   docker buildx build --target source-evidence --platform linux/amd64,linux/arm64 \
//     --build-arg HAPPY_EVIDENCE_SELECTION_SHA256="$pin" --output type=local,dest="$OUT/reports" -
// Receiver needs independently approved full revision and digests. Buildx
// default multi-platform split: linux_amd64/linux-amd64.json and arm64 peer.
// node scripts/docker-source-pair.cjs verify REV REPORTS AMD64_REPORT_SHA ARM64_REPORT_SHA
const {execFileSync} = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const {check, manifest, pins, forks, digest} = require("../docker/source-evidence.cjs");
const sha = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const equal = (a,b) => check(JSON.stringify(a) === JSON.stringify(b));

function selection(cwd, revision) {
  check(/^[0-9a-f]{40}$/.test(revision));
  const git = (...args) => execFileSync("git", ["--no-replace-objects","-c","protocol.allow=never",
    "-c","core.fsmonitor=false", ...args], {cwd,timeout:30000, maxBuffer:16<<20,
    env:{PATH:process.env.PATH,GIT_NO_LAZY_FETCH:"1",GIT_OPTIONAL_LOCKS:"0"},
    stdio:["ignore","pipe","ignore"]});
  check(git("rev-parse","--verify","HEAD^{commit}").toString() === revision+"\n");
  check(git("status","--porcelain=v1","--untracked-files=no","--ignore-submodules=none").length === 0);
  const rows = git("ls-tree","-rz","--full-tree",revision).toString().split("\0");
  check(rows.pop() === "");
  const entries = rows.map(line => {
    const [,mode,id,name] = /^(100644|100755) blob ([a-f0-9]{40})\t(.+)$/.exec(line);
    check(name !== "happy-source-selection.json");
    return [name,mode,id];
  });
  const bytes = manifest(revision,entries);
  const map = new Map(JSON.parse(bytes).files.map(([p,,id]) => [p,id]));
  const blob = p => git("cat-file","blob",map.get(p));
  return {bytes,map,blob};
}

function approved(input) {
  const trees = new Map();
  for (const [name,dir] of forks) {
    const entries = [...input.map.keys()].filter(p=>p.startsWith(dir+"/")).sort();
    trees.set(name,digest(JSON.stringify(entries.map(p=>[p.slice(dir.length+1),digest(input.blob(p))]))));
  }
  const lock = input.blob("web/package-lock.json");
  const mod = input.blob("go.mod"), sum = input.blob("go.sum");
  const versions = new Map([...mod.toString().matchAll(/^\s+(\S+) (v\S+)/gm)].map(([,p,v])=>[p,v]));
  return {trees, versions, lock:digest(lock), packages:JSON.parse(lock).packages, mod:digest(mod),
    sum:digest(sum), sums:new Set(sum.toString().split("\n")), installer:digest(input.blob("docker/install-pinned-frp.sh"))};
}
function verifyReport(raw, arch, commit, selectionSHA256, expected) {
  const data = JSON.parse(raw);
  const {happySHA256,frontend,go} = data;
  const {node,builderArch,installed} = frontend;
  check(sha(happySHA256) && /^v24\.\d+\.\d+$/.test(node) && ["arm64","x64"].includes(builderArch));
  const names = new Set();
  for (const {path:p, version, integrity} of installed) {
    check(Object.hasOwn(expected.packages,p) && p.startsWith("node_modules/") && !names.has(p));
    names.add(p);
    const pkg = expected.packages[p];
    check(pkg.version === version && pkg.integrity === integrity && /^sha512-/.test(integrity));
  }
  equal([...names],[...names].sort());
  const root = expected.packages[""];
  for (const name of Object.keys({...root.dependencies,...root.devDependencies})) check(names.has("node_modules/"+name));
  const deps = new Set();
  const linked = go.linked.map(({name,version,digest}) => {
    check(expected.versions.has(name) && expected.versions.get(name) === version && !deps.has(name));
    deps.add(name);
    if (forks.has(name)) return {name,version,localTreeSHA256:expected.trees.get(name)};
    check(expected.sums.has(name+" "+version+" "+digest));
    return {name,version,digest};
  });
  for (const name of forks.keys()) check(deps.has(name));
  check(linked.length > forks.size);
  const pin = pins[arch];
  const canonical = {
    schema:"happy-docker-source-evidence/v2", target:"linux/"+arch, happySHA256,
    frontend:{node,builderArch,lockSHA256:expected.lock,
      installed:installed.map(({path,version,integrity})=>({path,version,integrity}))},
    go:{version:"go1.27.4",modSHA256:expected.mod,sumSHA256:expected.sum,linked},
    frp:{source:"https://github.com/fatedier/frp/releases/download/v0.72.0/frp_0.72.0_linux_"+arch+".tar.gz",
      archivePinSHA256:pin.archive, installerSHA256:expected.installer, frpcSHA256:pin.frpc, frpsSHA256:pin.frps,
      licenseSHA256:"c6596eb7be8581c18be736c846fb9173b69eccf6ef94c5135893ec56bd92ba08"},
    source:{commit,selectionSHA256},
  };
  check(raw.toString() === JSON.stringify(canonical)+"\n");
  return happySHA256;
}
function verify(cwd, commit, root, amd, arm) {
  check(sha(amd) && sha(arm) && amd !== arm && path.isAbsolute(root));
  const input = selection(cwd,commit), expected = approved(input);
  const selectionSHA256 = digest(input.bytes), binaries = {};
  const pins = {amd64:amd,arm64:arm};
  const held = [];
  function exact(file, children) {
    const s = fs.lstatSync(file,{bigint:true});
    check(fs.realpathSync(file) === file);
    held.push([file,s]);
    if (children) {
      check(s.isDirectory());
      equal(fs.readdirSync(file).sort(), children);
      return;
    }
    check(s.isFile() && s.nlink === 1n && s.size > 0n && s.size < 1048576n);
    return fs.readFileSync(file);
  }
  exact(root,["linux_amd64","linux_arm64"]);
  for (const arch of Object.keys(pins)) {
    const folder = path.join(root,"linux_"+arch), name = "linux-"+arch+".json";
    exact(folder,[name]);
    const raw = exact(path.join(folder,name));
    check(digest(raw) === pins[arch]);
    binaries[arch] = verifyReport(raw,arch,commit,selectionSHA256,expected);
  }
  check(binaries.amd64 !== binaries.arm64 && selection(cwd,commit).bytes === input.bytes);
  for (const [file,prev] of held) {
    const after = fs.lstatSync(file,{bigint:true});
    check(fs.realpathSync(file) === file && ["dev","ino","ctimeNs","mtimeNs","size","mode","nlink"]
      .every(k => prev[k] === after[k]));
  }
  return {status:"source-report-comparison-only",commit,selectionSHA256,reportSHA256:pins,
    reportedHappySHA256:binaries,recipeIdentity:"git-only",imageVerified:false,builderAttested:false};
}
if (require.main === module) {
  try {
    const [cmd,...args] = process.argv.slice(2);
    if (cmd === "manifest" && args.length === 1) process.stdout.write(selection(process.cwd(),args[0]).bytes);
    else if (cmd === "verify" && args.length === 4) console.log(JSON.stringify(verify(process.cwd(),...args)));
    else throw new Error();
  } catch { console.error("refused source reports: check reviewed revision, archive selection and independent report pins"); process.exitCode = 1; }
}
module.exports = {selection, verify};
