#!/usr/bin/env node
"use strict";
// No build commands. Use a clean, approved checkout and a trusted Git binary.
// stage-go-proxy alone writes approved inputs. No report supplies executable names.
// node scripts/docker-source-pair.cjs manifest REV > "$OUT/happy-source-selection.json"
// Optional, separate lock inventory for the builder, not the target:
// node scripts/docker-source-pair.cjs dependency-inputs REV linux/amd64  # or linux/arm64
// One operator-supplied canonical .tgz only. INPUTS_SHA256 is the independent
// pin of the full dependency-inputs stdout (with newline) for this builder.
// node scripts/docker-source-pair.cjs check-npm-archive REV linux/amd64 INPUTS_SHA256 node_modules/vue /private/vue-VERSION.tgz
// One explicit Go proxy @v directory, no cache search. Node 24; bounded ASCII ZIP32 only.
// node scripts/docker-source-pair.cjs check-go-module REV linux/amd64 INPUTS_SHA256 github.com/google/uuid /private/uuid/@v
// Linux Node 24: stage-go-proxy is the only writer; never starts a build.
// node scripts/docker-source-pair.cjs stage-go-proxy REV linux/amd64 INPUTS_SHA256 APPROVAL_SHA256 APPROVAL_JSON PRIVATE_PARENT POOL_A [POOL_B]
// Independent UTF-8 JSON.stringify + LF, in this exact order:
// {schema:"happy-go-proxy/v1",commit,buildPlatform,inputsSHA256,locationsSHA256,modules:[{name,version,rootIndex,infoSHA256}]}
// locationsSHA256 = SHA256(JSON.stringify([PRIVATE_PARENT,POOL_A,...])) (no LF).
// Canonical absolute paths, 0700 exclusive parent. Ordered plan.go.modules,
// zero-based rootIndex points to a cache/download-style root. Review exact
// original .info bytes separately. Only use the printed child after success
// and independent SHA256SUMS readback. Use a new separate GOMODCACHE and
// GOPROXY=file:///.../child with the pinned local Go toolchain; no fallback.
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
  // Both frontends are product source; each lock is approved as it is.
  const locks = {};
  for (const tree of ["web","console"]) {
    const lock = input.blob(tree + "/package-lock.json");
    locks[tree] = {lockSHA256:digest(lock), packages:JSON.parse(lock).packages};
  }
  const mod = input.blob("go.mod"), sum = input.blob("go.sum");
  const versions = new Map([...mod.toString().matchAll(/^\s+(\S+) (v\S+)/gm)].map(([,p,v])=>[p,v]));
  return {trees, versions, ...locks, mod:digest(mod),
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
    toolchain:image(/^FROM --platform=\$BUILDPLATFORM (golang:1\.27\.5-bookworm@sha256:[a-f0-9]{64}) AS toolchain$/gm),
    runtime:image(/^FROM (debian:trixie-slim@sha256:[a-f0-9]{64})$/gm),
  };
  check(recipe.startsWith("ARG HAPPY_PRODUCT_STAGE=source-product\n"));
  const candidates = [];
  function compatible(values, value) {
    if (values === undefined) return true;
    check(Array.isArray(values) && values.length && values.every(v=>typeof v==="string" && /^[a-z0-9_]+$/.test(v)));
    return values.includes(value);
  }
  function npmCandidates(packages) {
    const rows = [];
    for (const p of Object.keys(packages).sort()) {
      if (!p) continue;
      const row = packages[p];
      // A bundled dependency ships inside its parent's pinned tarball and is
      // never an independent download; the report still lists it.
      if (row.inBundle) { check(!row.resolved && !row.integrity); continue; }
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
      rows.push({path:p,version,integrity,optional:row.optional === true});
    }
    const root = packages[""];
    for (const name of Object.keys({...root.dependencies,...root.devDependencies}))
      check(rows.some(c=>c.path==="node_modules/"+name));
    return rows;
  }

  // Select the explicit require blocks only. Historical sums and a stale
  // upstream sum for a local replace are not build-input declarations.
  const mod = input.blob("go.mod").toString();
  const local = [], modules = [], replacements = new Set();
  let block = false;
  for (const line of mod.split("\n")) {
    if (!line || line === "module happy.local/happy" || line === "go 1.27.5") continue;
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
    frontend:{lockSHA256:expected.web.lockSHA256,candidates:npmCandidates(expected.web.packages)},
    console:{lockSHA256:expected.console.lockSHA256,candidates:npmCandidates(expected.console.packages)},
    go:{modSHA256:expected.mod,sumSHA256:expected.sum,modules,local},
    frpInstallerSHA256:expected.installer,targets,cacheVerified:false,imageVerified:false};
}

// Compare compressed bytes only. Never extract, execute or seed a cache.
function checkNpmArchive(cwd,commit,buildPlatform,inputsSHA256,entry,archive) {
  check(sha(inputsSHA256) && path.isAbsolute(archive));
  const plan = dependencyInputs(cwd,commit,buildPlatform);
  check(digest(JSON.stringify(plan)+"\n") === inputsSHA256);
  // The archive belongs to whichever lock declares the entry; an entry both
  // locks declare must match both, and the report names the owning tree.
  const owners = ["frontend","console"].filter(tree =>
    plan[tree].candidates.some(row => row.path === entry));
  check(owners.length >= 1);
  const tree = owners[0];
  const candidate = plan[tree].candidates.find(row=>row.path === entry);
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
    const matched = "sha512-" + hash.digest("base64");
    // An entry both locks declare is the same registry tarball: every owner
    // must pin the very bytes on disk, or the archive is refused.
    check(fs.readSync(fd,block,0,1,null) === 0
      && owners.every(t => matched === plan[t].candidates.find(r=>r.path===entry).integrity));
    check(digest(selection(cwd,commit).bytes) === plan.selectionSHA256);
    same(fs.fstatSync(fd,{bigint:true}));
    same(stat());
    return {status:"one-npm-archive-digest-matched",commit,selectionSHA256:plan.selectionSHA256,
      buildPlatform,inputsSHA256,tree,lockSHA256:plan[tree].lockSHA256,candidate,archiveBytes,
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

const sameFile=(a,b)=>check(["dev","ino","ctimeNs","mtimeNs","size","mode","nlink"].every(k=>a[k]===b[k]));
function readHeld(input) {
  const {fd,st}=input, raw=Buffer.alloc(Number(st.size));
  sameFile(st,fs.fstatSync(fd,{bigint:true}));
  for (let pos=0;pos<raw.length;) {
    const n=fs.readSync(fd,raw,pos,raw.length-pos,pos);
    check(n>0);
    pos+=n;
  }
  check(fs.readSync(fd,raw,0,1,raw.length)===0);
  sameFile(st,fs.fstatSync(fd,{bigint:true}));
  return raw;
}
function holdGoFile(held,file,limit) {
  const st=fs.lstatSync(file,{bigint:true});
  check(st.isFile() && st.nlink===1n && st.size>0n && st.size<=BigInt(limit)
    && fs.realpathSync(file)===file);
  const {O_RDONLY,O_NOFOLLOW,O_NONBLOCK}=fs.constants;
  check(O_NOFOLLOW && O_NONBLOCK);
  const fd=fs.openSync(file,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
  const item={fd,file,st};
  held.push(item);
  const raw=readHeld(item);
  item.sha256=digest(raw);
  return raw;
}
function recheckGoFiles(held) {
  for (const {fd,file,st} of held) {
    sameFile(st,fs.fstatSync(fd,{bigint:true}));
    sameFile(st,fs.lstatSync(file,{bigint:true}));
    check(fs.realpathSync(file)===file);
  }
}
function checkGoPair(held,row,folder) {
  check(row);
  const {name,version}=row;
  check(/^[a-z0-9._/-]+$/.test(name) && name.split('/').every(p=>p && !p.startsWith('.') && !p.endsWith('.'))
    && /^v[0-9a-z.+-]+$/.test(version));
  const base=path.join(folder,version);
  check(goH1(new Map([["go.mod",digest(holdGoFile(held,base+".mod",1048576))]]))===row.modH1);
  check(goZipH1(holdGoFile(held,base+".zip",64*1024*1024),name+"@"+version+"/")===row.h1);
}
function checkGoModule(cwd,commit,buildPlatform,inputsSHA256,name,folder) {
  check(sha(inputsSHA256) && path.isAbsolute(folder) && fs.realpathSync(folder)===folder);
  const plan=dependencyInputs(cwd,commit,buildPlatform);
  check(digest(JSON.stringify(plan)+"\n")===inputsSHA256);
  const row=plan.go.modules.find(m=>m.name===name);
  const dir=fs.lstatSync(folder,{bigint:true}), held=[];
  check(dir.isDirectory());
  try {
    checkGoPair(held,row,folder);
    check(digest(selection(cwd,commit).bytes)===plan.selectionSHA256);
    recheckGoFiles(held);
    check(fs.realpathSync(folder)===folder);
    sameFile(dir,fs.lstatSync(folder,{bigint:true}));
    return {status:"one-go-module-digests-matched",commit,buildPlatform,inputsSHA256,
      module:row,cacheVerified:false,imageVerified:false};
  } finally { for (const {fd} of held) fs.closeSync(fd); }
}

function approvedInfo(raw,version) {
  const info=JSON.parse(raw), body=JSON.stringify(info);
  check(raw.equals(Buffer.from(body)) || raw.equals(Buffer.from(body+"\n")));
  check(Object.keys(info).every(k=>["Version","Time","Origin"].includes(k)) && info.Version===version);
  check(typeof info.Time==="string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(info.Time));
  const seconds=info.Time.slice(0,19);
  check(new Date(seconds+"Z").toISOString()===seconds+".000Z");
  if (Object.hasOwn(info,"Origin")) {
    const allowed=["VCS","URL","Subdir","Hash","Ref","TagPrefix","TagSum","RepoSum"];
    check(info.Origin && typeof info.Origin==="object" && !Array.isArray(info.Origin)
      && Object.entries(info.Origin).every(([k,v])=>allowed.includes(k) && typeof v==="string"));
  }
}

// Linux, private exclusive workspace. Keep every input FD until completion.
// Any ambiguous replacement is left alone, never recursively removed.
function stageGoProxy(cwd,commit,buildPlatform,inputsSHA256,approvalSHA256,approval,parent,...pools) {
  check(process.platform==="linux" && sha(inputsSHA256) && sha(approvalSHA256)
    && pools.length>=1 && pools.length<=2);
  const plan=dependencyInputs(cwd,commit,buildPlatform);
  check(digest(JSON.stringify(plan)+"\n")===inputsSHA256 && plan.go.modules.length<=128);
  const locations=[parent,...pools], opts={bigint:true}, held=[], dirs=[], made=[];
  const children=new Map(), listed=new Map(), roster=new Map();
  const stat=p=>fs.lstatSync(p,opts);
  const identity=(a,b)=>check(a.dev===b.dev && a.ino===b.ino && a.mode===b.mode);
  const separate=(a,b)=>a!==b && !a.startsWith(b+"/") && !b.startsWith(a+"/");
  const privateDir=s=>check(s.isDirectory() && s.uid===BigInt(process.geteuid()) && (s.mode&0o7777n)===0o700n);
  const {O_DIRECTORY,O_NOFOLLOW,O_RDONLY,O_RDWR,O_EXCL,O_CREAT}=fs.constants;
  check(O_DIRECTORY && O_NOFOLLOW && separate(parent,fs.realpathSync(cwd)) && separate(parent,approval));
  const roots=locations.map((p,i)=>{
    check(path.isAbsolute(p) && p!=="/" && fs.realpathSync(p)===p
      && locations.slice(0,i).every(q=>separate(p,q)));
    const s=stat(p);
    check(s.isDirectory());
    if (!i) privateDir(s);
    return s;
  });
  function pinDir(p,expected) {
    const fd=fs.openSync(p,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    dirs.push(fd);
    const opened=fs.fstatSync(fd,opts);
    privateDir(opened);
    identity(expected,opened);
    const dir="/proc/self/fd/"+fd;
    roster.set(dir,[]);
    return dir;
  }
  function createDir(p) {
    fs.mkdirSync(p,{mode:0o700});
    const st=stat(p);
    made.push({p,st,dir:true});
    return pinDir(p,st);
  }
  function save(rel,bytes) {
    const parts=rel.split("/"), leaf=parts.pop();
    let at=children.get(""), stem="";
    for (const part of parts) {
      stem+=part+"/";
      if (!children.has(stem)) {
        children.set(stem,createDir(at+"/"+part));
        roster.get(at).push(part);
      }
      at=children.get(stem);
    }
    roster.get(at).push(leaf);
    const p=at+"/"+leaf, fd=fs.openSync(p,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW,0o600);
    try {
      const item={p,st:fs.fstatSync(fd,opts)};
      made.push(item);
      fs.writeFileSync(fd,bytes);
      fs.fsyncSync(fd);
      const st=fs.fstatSync(fd,opts);
      identity(item.st,st);
      check(st.nlink===1n && st.size===BigInt(bytes.length) && (st.mode&0o7777n)===0o600n
        && readHeld({fd,st}).equals(bytes));
      item.st=st;
    } finally { fs.closeSync(fd); }
  }
  try {
    const raw=holdGoFile(held,approval,65536);
    check(digest(raw)===approvalSHA256 && (held[0].st.mode&0o022n)===0n);
    const {modules}=JSON.parse(raw);
    check(Array.isArray(modules) && modules.length===plan.go.modules.length);
    const locationsSHA256=digest(JSON.stringify(locations));
    const expected=plan.go.modules.map(({name,version},i)=>{
      const {rootIndex,infoSHA256}=modules[i];
      check(Number.isInteger(rootIndex) && rootIndex>=0 && rootIndex<pools.length && sha(infoSHA256));
      return {name,version,rootIndex,infoSHA256};
    });
    check(raw.equals(Buffer.from(JSON.stringify({schema:"happy-go-proxy/v1",commit,buildPlatform,
      inputsSHA256,locationsSHA256,modules:expected})+"\n")));
    for (const [i,row] of plan.go.modules.entries()) {
      const {name,version,rootIndex,infoSHA256}=expected[i], base=pools[rootIndex];
      const folder=path.join(base,name,"@v"), first=held.length;
      check(folder.startsWith(base+"/") && fs.realpathSync(folder)===folder);
      checkGoPair(held,row,folder);
      const info=holdGoFile(held,path.join(folder,version+".info"),65536);
      check(digest(info)===infoSHA256);
      approvedInfo(info,version);
      for (const item of held.slice(first)) {
        const rel=path.relative(base,item.file);
        check(!listed.has(rel));
        listed.set(rel,item);
      }
    }
    function recheck() {
      check(digest(selection(cwd,commit).bytes)===plan.selectionSHA256);
      recheckGoFiles(held);
      locations.forEach((p,i)=>{
        check(fs.realpathSync(p)===p);
        identity(roots[i],stat(p));
      });
    }
    recheck();
    const parentFD=pinDir(parent,roots[0]);
    const root=fs.mkdtempSync(parentFD+"/happy-proxy-"), folder=path.basename(root), st=stat(root);
    made.push({p:root,st,dir:true});
    children.set("",pinDir(root,st));
    let sums="";
    for (const [rel,item] of listed) {
      const bytes=readHeld(item);
      check(digest(bytes)===item.sha256);
      save(rel,bytes);
      sums+=item.sha256+"  "+rel+"\n";
    }
    save("SHA256SUMS",Buffer.from(sums));
    for (const fd of [...dirs].reverse()) fs.fsyncSync(fd);
    recheck();
    for (const [dir,names] of roster) if (dir!==parentFD) equal(fs.readdirSync(dir).sort(),names.sort());
    for (const item of made) (item.dir ? identity : sameFile)(item.st,stat(item.p));
    identity(st,stat(path.join(parent,folder)));
    return {status:"go-proxy-inputs-staged",commit,buildPlatform,inputsSHA256,approvalSHA256,folder,
      sumsSHA256:digest(sums),modules:expected.length,cacheVerified:false,imageVerified:false};
  } catch (error) {
    for (const {p,st,dir} of made.reverse()) {
      try {
        identity(st,stat(p));
        if (dir) fs.rmdirSync(p); else fs.unlinkSync(p);
      } catch { /* retain any uncertain entry */ }
    }
    throw error;
  } finally {
    for (const {fd} of held) fs.closeSync(fd);
    for (const fd of dirs) fs.closeSync(fd);
  }
}

function verifyReport(raw, arch, commit, selectionSHA256, expected) {
  const data = JSON.parse(raw);
  const {happySHA256,frontend,console:consoleSection,go} = data;
  check(sha(happySHA256));
  // Each frontend section must mirror its own approved lock, exactly.
  const installed = {};
  for (const tree of ["frontend","console"]) {
    const section = tree === "frontend" ? frontend : consoleSection;
    const packages = tree === "frontend" ? expected.web.packages : expected.console.packages;
    const {node,builderArch,list} = {node:section.node, builderArch:section.builderArch, list:section.installed};
    check(/^v24\.\d+\.\d+$/.test(node) && ["arm64","x64"].includes(builderArch));
    const names = new Set();
    for (const {path:p, version, integrity} of list) {
      check(Object.hasOwn(packages,p) && p.startsWith("node_modules/") && !names.has(p));
      names.add(p);
      const pkg = packages[p];
      // A bundled row has no integrity of its own; its parent's tarball pins it.
      check(pkg.inBundle ? integrity === undefined
        : pkg.version === version && pkg.integrity === integrity && /^sha512-/.test(integrity));
    }
    equal([...names],[...names].sort());
    const root = packages[""];
    for (const name of Object.keys({...root.dependencies,...root.devDependencies})) check(names.has("node_modules/"+name));
    installed[tree] = {node,builderArch,lockSHA256:tree === "frontend" ? expected.web.lockSHA256 : expected.console.lockSHA256,
      installed:list.map(({path,version,integrity})=>({path,version,integrity}))};
  }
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
    frontend:installed.frontend, console:installed.console,
    go:{version:"go1.27.5",modSHA256:expected.mod,sumSHA256:expected.sum,linked},
    frp:{source:"https://github.com/fatedier/frp/releases/download/v0.72.0/frp_0.72.0_linux_"+arch+".tar.gz",
      archivePinSHA256:pin.archive, installerSHA256:expected.installer, frpcSHA256:pin.frpc, frpsSHA256:pin.frps,
      licenseSHA256:"c6596eb7be8581c18be736c846fb9173b69eccf6ef94c5135893ec56bd92ba08"},
    source:{commit,selectionSHA256},
  };
  if (raw.toString() !== JSON.stringify(canonical)+"\n") {
    const a = JSON.parse(raw), b = canonical;
    for (const key of new Set([...Object.keys(a),...Object.keys(b)]))
      process.stderr.write(key + ": " + (JSON.stringify(a[key]) === JSON.stringify(b[key]) ? "same" : "DIFF " + JSON.stringify(a[key]).slice(0,160) + " <> " + JSON.stringify(b[key]).slice(0,160)) + "\n");
  }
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
    else if (cmd === "stage-go-proxy" && (args.length === 7 || args.length === 8))
      console.log(JSON.stringify(stageGoProxy(process.cwd(),...args)));
    else if (cmd === "verify" && args.length === 4) console.log(JSON.stringify(verify(process.cwd(),...args)));
    else throw new Error();
  } catch { console.error("refused source reports: check reviewed revision, archive selection and independent report pins"); process.exitCode = 1; }
}
module.exports = {selection, verify};
