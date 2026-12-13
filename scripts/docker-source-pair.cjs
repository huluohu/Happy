#!/usr/bin/env node
"use strict";
// Read-only; no build commands. Use a clean, approved checkout and a trusted
// Git binary. No report supplies paths, Git arguments or executable names.
// node scripts/docker-source-pair.cjs manifest REV > "$OUT/happy-source-selection.json"
// Optional, separate lock inventory for the builder, not the target:
// node scripts/docker-source-pair.cjs dependency-inputs REV linux/amd64  # or linux/arm64
// One operator-supplied canonical .tgz only. INPUTS_SHA256 is the independent
// pin of the full dependency-inputs stdout (with newline) for this builder.
// node scripts/docker-source-pair.cjs check-npm-archive REV linux/amd64 INPUTS_SHA256 node_modules/vue /private/vue-VERSION.tgz
// One explicit Go proxy @v directory, no cache search. Node 24; bounded ASCII ZIP32 only.
// node scripts/docker-source-pair.cjs check-go-module REV linux/amd64 INPUTS_SHA256 github.com/google/uuid /private/uuid/@v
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
// Read only the selected Git blobs, never a host package cache. This is
// specific to the Linux, glibc BUILDPLATFORM stages of the source recipe.
// Optional lock candidates need not actually be installed or linked.
function dependencyInputs(cwd, commit, buildPlatform) {
  check(["linux/amd64","linux/arm64"].includes(buildPlatform));
  const cpu = buildPlatform === "linux/amd64" ? "x64" : "arm64";
  const input = selection(cwd,commit), expected = approved(input);
  const recipe = input.blob("Dockerfile").toString();
  const image = pattern => {
    const matches = [...recipe.matchAll(pattern)];
    check(matches.length === 1);
    return matches[0][1];
  };
  const bases = {
    frontend:image(/^FROM --platform=\$BUILDPLATFORM (node:24-bookworm-slim@sha256:[a-f0-9]{64}) AS frontend$/gm),
    toolchain:image(/^FROM --platform=\$BUILDPLATFORM (golang:1\.27\.4-bookworm@sha256:[a-f0-9]{64}) AS toolchain$/gm),
    runtime:image(/^FROM (debian:trixie-slim@sha256:[a-f0-9]{64})$/gm),
  };
  check(recipe.startsWith("ARG HAPPY_PRODUCT_STAGE=source-product\n"));
  const candidates = [];
  function compatible(values, value) {
    if (values === undefined) return true;
    check(Array.isArray(values) && values.length && values.every(v=>typeof v==="string" && /^[a-z0-9_]+$/.test(v)));
    return values.includes(value);
  }
  const packages = expected.packages;
  for (const p of Object.keys(packages).sort()) {
    if (!p) continue;
    const row = packages[p];
    const os = compatible(row.os,"linux"), arch = compatible(row.cpu,cpu), libc = compatible(row.libc,"glibc");
    if (!(os && arch && libc)) {
      check(row.optional === true);
      continue;
    }
    const {version,integrity,resolved} = row, name = p.split("node_modules/").at(-1);
    check(/^(?:node_modules\/(?:@[a-zA-Z0-9_-]+\/)?[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\/?)+$/.test(p)
      && /^\d+\.\d+\.\d+(?:[-+][a-zA-Z0-9.-]+)?$/.test(version)
      && /^sha512-[a-zA-Z0-9+/]{86}==$/.test(integrity)
      && resolved === "https://registry.npmjs.org/"+name+"/-/"+name.split("/").at(-1)+"-"+version+".tgz"
      && !row.link && (row.optional === undefined || typeof row.optional === "boolean"));
    candidates.push({path:p,version,integrity,optional:row.optional === true});
  }
  const root = packages[""];
  for (const name of Object.keys({...root.dependencies,...root.devDependencies}))
    check(candidates.some(c=>c.path==="node_modules/"+name));

  // Select the explicit require blocks only. Historical sums and a stale
  // upstream sum for a local replace are not build-input declarations.
  const mod = input.blob("go.mod").toString();
  const local = [], modules = [], replacements = new Set();
  let block = false;
  for (const line of mod.split("\n")) {
    if (!line || line === "module happy.local/happy" || line === "go 1.27.4") continue;
    if (line === "require (") { check(!block); block=true; continue; }
    if (line === ")") { check(block); block=false; continue; }
    if (!block) {
      const [,name,version,dir] = /^replace (\S+)(?: (v\S+))? => \.\/(\S+)$/.exec(line);
      check(forks.get(name)===dir && (!version || expected.versions.get(name)===version) && !replacements.has(name));
      replacements.add(name);
      continue;
    }
    const [,name,version] = /^\t([a-zA-Z0-9_./-]+) (v[a-zA-Z0-9.+-]+)(?: \/\/ indirect)?$/.exec(line);
    check(expected.versions.get(name)===version);
    if (forks.has(name)) {
      local.push({name,version,directory:forks.get(name),localTreeSHA256:expected.trees.get(name)});
    } else {
      const sum = suffix => {
        const prefix = name+" "+version+suffix+" ";
        const matches = [...expected.sums].filter(line=>line.startsWith(prefix));
        check(matches.length === 1);
        const value = matches[0].slice(prefix.length);
        check(/^h1:[A-Za-z0-9+/]{43}=$/.test(value));
        return value;
      };
      modules.push({name,version,h1:sum(""),modH1:sum("/go.mod")});
    }
  }
  check(!block && replacements.size===forks.size && local.length===forks.size
    && modules.length && local.length+modules.length===expected.versions.size);
  const installer = input.blob("docker/install-pinned-frp.sh").toString();
  check(installer.includes("\nversion=0.72.0\n"));
  const targets = ["amd64","arm64"].map(arch=>{
    const frpArchiveSHA256 = pins[arch].archive;
    check(installer.includes("\n  "+arch+":*) sum="+frpArchiveSHA256+" ;;\n"));
    return {platform:"linux/"+arch,frpArchiveSHA256};
  });
  check(selection(cwd,commit).bytes===input.bytes);
  return {status:"source-lock-inputs-only",commit,selectionSHA256:digest(input.bytes),buildPlatform,bases,
    frontend:{lockSHA256:expected.lock,candidates},go:{modSHA256:expected.mod,sumSHA256:expected.sum,modules,local},
    frpInstallerSHA256:expected.installer,targets,cacheVerified:false,imageVerified:false};
}

// Compare compressed bytes only. Never extract, execute or seed a cache.
function checkNpmArchive(cwd,commit,buildPlatform,inputsSHA256,entry,archive) {
  check(sha(inputsSHA256) && path.isAbsolute(archive));
  const plan = dependencyInputs(cwd,commit,buildPlatform);
  check(digest(JSON.stringify(plan)+"\n") === inputsSHA256);
  const candidate = plan.frontend.candidates.find(row=>row.path === entry);
  // dependencyInputs checked the exact registry tarball URL for this path.
  check(candidate && path.basename(archive) === entry.split("/").at(-1)+"-"+candidate.version+".tgz");
  const stat = () => {
    const s = fs.lstatSync(archive,{bigint:true});
    check(s.isFile() && s.nlink === 1n && s.size > 0n && s.size <= 134217728n
      && fs.realpathSync(archive) === archive);
    return s;
  };
  const before = stat();
  const same = s => check(["dev","ino","ctimeNs","mtimeNs","size","mode","nlink"]
    .every(k=>s[k] === before[k]));
  const {O_RDONLY,O_NOFOLLOW,O_NONBLOCK} = fs.constants;
  check(O_NOFOLLOW && O_NONBLOCK);
  const fd = fs.openSync(archive,O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  try {
    same(fs.fstatSync(fd,{bigint:true}));
    const hash = require("node:crypto").createHash("sha512");
    const block = Buffer.alloc(65536), archiveBytes = Number(before.size);
    for (let count=0; count<archiveBytes;) {
      const n = fs.readSync(fd,block,0,Math.min(block.length,archiveBytes-count),null);
      check(n>0);
      hash.update(block.subarray(0,n));
      count+=n;
    }
    check(fs.readSync(fd,block,0,1,null) === 0
      && "sha512-"+hash.digest("base64") === candidate.integrity);
    check(digest(selection(cwd,commit).bytes) === plan.selectionSHA256);
    same(fs.fstatSync(fd,{bigint:true}));
    same(stat());
    return {status:"one-npm-archive-digest-matched",commit,selectionSHA256:plan.selectionSHA256,
      buildPlatform,inputsSHA256,lockSHA256:plan.frontend.lockSHA256,candidate,archiveBytes,
      cacheVerified:false,imageVerified:false};
  } finally { fs.closeSync(fd); }
}

// Go 1.27.4 cmd/go/internal/modfetch.goModSum and x/mod/sumdb/dirhash.
// The digest covers sorted original paths and contents, not ZIP metadata.
function goH1(files) {
  const sum = require("node:crypto").createHash("sha256");
  for (const name of [...files.keys()].sort()) sum.update(files.get(name)+"  "+name+"\n");
  return "h1:"+sum.digest("base64");
}

// Deliberately bounded subset of proxy archives: ordinary ASCII regular
// files, contiguous ZIP32 with no extras/comments, optionally Go descriptors.
// Validate lengths and names for the entire set before inflating any entry.
function goZipH1(zip, prefix) {
  const {inflateRawSync,crc32} = require("node:zlib");
  const u16 = at => zip.readUInt16LE(at), u32 = at => zip.readUInt32LE(at);
  const end = zip.length-22;
  check(end>0 && u32(end)===0x06054b50 && !u32(end+4) && !u16(end+20));
  const count = u16(end+10), start = u32(end+16);
  check(count && count<=16384 && u16(end+8)===count && start+u32(end+12)===end);
  const entries = [], paths = new Map();
  let c = start, total = 0;
  for (let i=0;i<count;i++) {
    check(u32(c)===0x02014b50 && !u32(c+30) && !u16(c+34));
    check([0,3].includes(zip[c+5]) && [10,20].includes(u16(c+6)));
    const flags=u16(c+8), method=u16(c+10), len=u16(c+28), a=u32(c+42);
    const size=u32(c+24), packed=u32(c+20), crc=u32(c+16), attrs=u32(c+38);
    total+=size;
    check(!(flags & ~0x808) && (method===0 || method===8)
      && !(attrs & 0x18) && [0,8].includes(attrs>>>28)
      && size<=16*1024*1024 && total<=128*1024*1024 && len<=1024);
    const raw = zip.subarray(c+46,c+46+len), name = raw.toString("latin1");
    check(raw.length===len && name.startsWith(prefix));
    const parts = name.slice(prefix.length).split("/");
    check(parts.length<=32 && paths.size+parts.length<=65536);
    let rel="";
    for (const [j,part] of parts.entries()) {
      check(/^[A-Za-z0-9!#$%&()+,.=@\[\]^_{}~ -]+$/.test(part) && !part.endsWith(".")
        && !/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i.test(part));
      rel+=part;
      const dir=j+1<parts.length, key=rel.toLowerCase();
      check(!paths.has(key) || (dir && paths.get(key)===rel));
      paths.set(key,dir ? rel : null);
      rel+="/";
    }
    if (parts.at(-1).toLowerCase()==="go.mod") check(parts.length===1 && parts[0]==="go.mod");
    const data=a+30+len, tail=data+packed;
    check(tail<=start && u32(a)===0x04034b50 && u16(a+4)===u16(c+6) && u16(a+6)===flags && u16(a+8)===method
      && u16(a+26)===len && !u16(a+28) && raw.equals(zip.subarray(a+30,data)));
    const descriptor=!!(flags&8), info=descriptor ? tail+4 : a+14;
    if (descriptor) check(!u32(a+14) && !u32(a+18) && !u32(a+22) && u32(tail)===0x08074b50);
    check(u32(info)===crc && u32(info+4)===packed && u32(info+8)===size);
    entries.push({name,a,data,tail,size,crc,method,next:tail+(descriptor ? 16 : 0)});
    c+=46+len;
  }
  check(c===end);
  entries.sort((a,b)=>a.a-b.a);
  let offset=0;
  for (const e of entries) { check(e.a===offset); offset=e.next; }
  check(offset===start);
  const files = new Map();
  for (const e of entries) {
    let body = zip.subarray(e.data,e.tail);
    if (e.method===8) {
      const result=inflateRawSync(body,{info:true,maxOutputLength:Math.max(1,e.size)});
      check(result.engine.bytesWritten===body.length);
      body=result.buffer;
    }
    check(body.length===e.size && crc32(body)===e.crc);
    files.set(e.name,digest(body));
  }
  return goH1(files);
}

function checkGoModule(cwd,commit,buildPlatform,inputsSHA256,name,folder) {
  check(sha(inputsSHA256) && path.isAbsolute(folder) && fs.realpathSync(folder)===folder);
  const plan=dependencyInputs(cwd,commit,buildPlatform);
  check(digest(JSON.stringify(plan)+"\n")===inputsSHA256);
  const row=plan.go.modules.find(m=>m.name===name);
  check(row && /^[a-z0-9._/-]+$/.test(name) && name.split('/').every(p=>p && !p.startsWith('.') && !p.endsWith('.')) && /^v[0-9a-z.+-]+$/.test(row.version));
  const dir=fs.lstatSync(folder,{bigint:true}), held=[];
  check(dir.isDirectory());
  const same=(a,b)=>check(["dev","ino","ctimeNs","mtimeNs","size","mode","nlink"].every(k=>a[k]===b[k]));
  const read=(ext,limit)=>{
    const file=path.join(folder,row.version+ext);
    const st=fs.lstatSync(file,{bigint:true});
    check(st.isFile() && st.nlink===1n && st.size>0n && st.size<=BigInt(limit));
    const {O_RDONLY,O_NOFOLLOW,O_NONBLOCK}=fs.constants;
    check(O_NOFOLLOW && O_NONBLOCK);
    const fd=fs.openSync(file,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    held.push({fd,file,st});
    same(st,fs.fstatSync(fd,{bigint:true}));
    const raw=Buffer.alloc(Number(st.size));
    for (let pos=0;pos<raw.length;) {
      const n=fs.readSync(fd,raw,pos,raw.length-pos,null);
      check(n>0);
      pos+=n;
    }
    check(fs.readSync(fd,raw,0,1,null)===0);
    return raw;
  };
  try {
    check(goH1(new Map([["go.mod",digest(read(".mod",1048576))]]))===row.modH1);
    check(goZipH1(read(".zip",64*1024*1024),name+"@"+row.version+"/")===row.h1);
    check(digest(selection(cwd,commit).bytes)===plan.selectionSHA256);
    for (const {fd,file,st} of held) {
      same(st,fs.fstatSync(fd,{bigint:true}));
      same(st,fs.lstatSync(file,{bigint:true}));
    }
    check(fs.realpathSync(folder)===folder);
    same(dir,fs.lstatSync(folder,{bigint:true}));
    return {status:"one-go-module-digests-matched",commit,buildPlatform,inputsSHA256,
      module:row,cacheVerified:false,imageVerified:false};
  } finally { for (const {fd} of held) fs.closeSync(fd); }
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
    else if (cmd === "dependency-inputs" && args.length === 2)
      console.log(JSON.stringify(dependencyInputs(process.cwd(),...args)));
    else if (cmd === "check-npm-archive" && args.length === 5)
      console.log(JSON.stringify(checkNpmArchive(process.cwd(),...args)));
    else if (cmd === "check-go-module" && args.length === 5)
      console.log(JSON.stringify(checkGoModule(process.cwd(),...args)));
    else if (cmd === "verify" && args.length === 4) console.log(JSON.stringify(verify(process.cwd(),...args)));
    else throw new Error();
  } catch { console.error("refused source reports: check reviewed revision, archive selection and independent report pins"); process.exitCode = 1; }
}
module.exports = {selection, verify};
