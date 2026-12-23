"use strict";
// Synthetic metadata only. No Go/Docker invocation or downloads.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {report, file, tree} = require("../docker/source-evidence.cjs");
const read = p => fs.readFileSync(path.join(__dirname, "..", p), "utf8");
const lock = JSON.parse(read("web/package-lock.json"));
const installed = {...lock.packages};
delete installed[""];
const consoleLock = JSON.parse(read("console/package-lock.json"));
const consoleInstalled = {...consoleLock.packages};
delete consoleInstalled[""];
const mod = read("go.mod"), sum = read("go.sum");
const native = read("scripts/frp-native-supplement.py");
function fixture(arch) {
  const [, archive, frpc, frps] = native.match(new RegExp('"' + arch + '": \\(\\s*"(\\w+)",\\s*\\d+,\\s*"(\\w+)",\\s*"(\\w+)"'));
  const local = {"github.com/fclairamb/ftpserverlib":"ftpserverlib", "github.com/go-filesystems/smb":"smb"};
  const info = {
    GoVersion: "go1.27.5", Path: "happy.local/happy/cmd/happy", Main: {Path:"happy.local/happy"},
    Settings: [{Key:"GOOS",Value:"linux"},{Key:"GOARCH", Value:arch},{Key:"CGO_ENABLED",Value:"0"},
      {Key:"-ldflags",Value:"not-for-export"}],
    Deps: [...mod.matchAll(/^\t(\S+) (v\S+)/gm)].map(([,Path,Version]) => {
      if (local[Path]) return {Path, Version, Replace:{Path:"./third_party/" + local[Path],Version:"(devel)"}};
      const row = sum.split("\n").find(s => s.startsWith(Path + " " + Version + " "));
      return {Path, Version, Sum:row.split(" ")[2]};
    }),
  };
  const data = {
    "package-lock.json":lock, "node_modules/.package-lock.json":{packages:structuredClone(installed)},
    "/console/package-lock.json":consoleLock,
    "/console/node_modules/.package-lock.json":{packages:structuredClone(consoleInstalled)},
    "/inputs/go.mod":mod, "/inputs/go.sum":sum, "/inputs/happy.modules":info,
    "/inputs/install-pinned-frp.sh":read("docker/install-pinned-frp.sh"),
  };
  for (const [name, pkg] of Object.entries(installed))
    data[name + "/package.json"] = {name:name.split("node_modules/").at(-1),version:pkg.version};
  for (const [name, pkg] of Object.entries(consoleInstalled))
    data["/console/" + name + "/package.json"] = {name:name.split("node_modules/").at(-1),version:pkg.version};
  const digests = {
    "/products/happy":"a".repeat(64),
    "/products/frp/usr/local/libexec/happy/frpc":frpc,
    "/products/frp/usr/local/libexec/happy/frps":frps,
    "/products/frp/usr/share/doc/happy/licenses/frp-Apache-2.0.txt":native.match(/LICENSE_SHA256 = "(\w+)"/)[1],
  };
  const collect = () => report(arch, p => {
    assert.ok(Object.hasOwn(data,p) || Object.hasOwn(digests,p));
    return {text:()=>data[p],json:()=>data[p],sha:digests[p] || "b".repeat(64)};
  }, p => { assert.ok(Object.values(local).some(k=>p==="/inputs/third_party/"+k)); return "c".repeat(64); });
  return {archive, data, digests, info, collect};
}
for (const arch of ["amd64","arm64"]) {
  test(arch + ": export selected fields only, bind actual target and native pins", () => {
    const f = fixture(arch), result = f.collect();
    assert.equal(result.target, "linux/" + arch);
    assert.equal(result.frp.archivePinSHA256, f.archive);
    assert.equal(result.frontend.installed.length, Object.keys(installed).length);
    assert.equal(result.console.installed.length, Object.keys(consoleInstalled).length);
    assert.equal(result.frontend.node, result.console.node);
    assert.equal(result.go.linked.filter(d=>d.localTreeSHA256).length, 2);
    assert.ok(!JSON.stringify(result).includes("not-for-export"));
  });
  test(arch + ": reject inconsistent build products and locks", () => {
    for (const change of [
      f=>f.info.Settings[1].Value="other",
      f=>f.info.Deps.find(d=>d.Replace).Replace.Path="../smb",
      f=>f.info.Deps.find(d=>!d.Replace).Sum="h1:"+"a".repeat(43)+"=",
      f=>f.data["node_modules/.package-lock.json"].packages["node_modules/vue"].integrity="changed",
      f=>delete f.data["node_modules/.package-lock.json"].packages["node_modules/vue"],
      f=>f.data["node_modules/vue/package.json"].version="0.0.0",
      f=>delete f.data["/console/node_modules/.package-lock.json"].packages["node_modules/vite"],
      f=>f.data["/console/node_modules/vite/package.json"].version="0.0.0",
      f=>f.data["/inputs/install-pinned-frp.sh"]=f.data["/inputs/install-pinned-frp.sh"].replace(f.archive,"changed"),
      f=>f.digests["/products/frp/usr/local/libexec/happy/frpc"]="a".repeat(64),
    ]) {
      const f = fixture(arch);
      change(f);
      assert.throws(f.collect);
    }
  });
}
test("actual replacement trees, no links", () => {
  for (const dir of ["smb","ftpserverlib"])
    assert.match(tree(path.join(__dirname,"../third_party",dir)), /^[a-f0-9]{64}$/);
  const root = fs.mkdtempSync(path.join(require("node:os").tmpdir(),"happy-evidence-"));
  try {
    fs.symlinkSync(__dirname, path.join(root,"link"),"dir");
    assert.throws(()=>file(path.join(root,"link",path.basename(__filename))));
    assert.throws(()=>tree(root));
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
});
test("opt-in scratch stage only, default final image still uses core", () => {
  const recipe = read("Dockerfile");
  assert.match(recipe,/^ARG HAPPY_PRODUCT_STAGE=source-product\n/);
  assert.match(recipe,/FROM core AS source-inspect[\s\S]+source-product:linux[\s\S]+go version -m -json \/out\/happy/);
  assert.match(recipe,/FROM frontend AS source-report[\s\S]+from=source-inspect,source=\/out,target=\/products/);
  assert.match(recipe,/FROM scratch AS source-evidence\nARG TARGETARCH\nCOPY --from=source-report \/report.json \/linux-\$\{TARGETARCH\}.json\n\nFROM debian:/);
  assert.ok(read(".dockerignore").includes("!docker/source-evidence.cjs\n"));
  assert.ok(!recipe.slice(recipe.lastIndexOf("\nFROM ")).includes("source-report"));
});

test("v2: local Git selection, two approved reports only, no Docker or publisher", () => {
  const {selection,verify} = require("./docker-source-pair.cjs");
  const {digest,bindSource,manifest} = require("../docker/source-evidence.cjs");
  const tmp = fs.mkdtempSync(path.join(require("node:os").tmpdir(),"happy-selection-"));
  const src = path.join(tmp,"src"), reports = path.join(tmp,"reports");
  const git = (...args) => require("node:child_process").execFileSync("git", args, {cwd:src,
    env:{PATH:process.env.PATH, GIT_CONFIG_NOSYSTEM:"1", GIT_CONFIG_GLOBAL:"/dev/null"}}).toString().trim();
  function put(name, data) {
    const p = path.join(src,name);
    fs.mkdirSync(path.dirname(p),{recursive:true});
    fs.writeFileSync(p,data,{mode:0o644});
    fs.chmodSync(p,0o644);
  }
  try {
    for (const f of ["Dockerfile",".dockerignore","web/package-lock.json","console/package-lock.json","go.mod","go.sum",
      "docker/install-pinned-frp.sh","docker/source-evidence.cjs"]) put(f,read(f));
    for (const f of ["web/package.json","web/embed.go","console/package.json","console/embed.go",
      "cmd/happy/main.go","internal/core/service_bulk_stop.go"])
      put(f,"owned fixture");
    for (const dir of ["smb","ftpserverlib"])
      for (const f of ["go.mod","UPSTREAM.patch","owned.go"]) put("third_party/"+dir+"/"+f,f);
    git("init","-q");
    git("add","-f",".");
    git("-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","-qm","fixture");
    const rev = git("rev-parse","HEAD");
    const {bytes} = selection(src,rev), pin = digest(bytes);
    const inputs = (platform, ref=rev) => {
      const args = [path.join(__dirname,"docker-source-pair.cjs"),"dependency-inputs",ref,platform];
      return JSON.parse(require("node:child_process").execFileSync(process.execPath,args,
        {cwd:src,timeout:30000,stdio:["ignore","pipe","pipe"]}));
    };
    for (const platform of ["linux/amd64","linux/arm64"]) {
      const plan = inputs(platform);
      assert.equal(plan.status,"source-lock-inputs-only");
      assert.equal(plan.commit,rev);
      assert.equal(plan.selectionSHA256,pin);
      assert.equal(plan.buildPlatform,platform);
      assert.equal(plan.cacheVerified,false);
      assert.equal(plan.imageVerified,false);
      assert.equal(plan.frontend.lockSHA256,digest(read("web/package-lock.json")));
      assert.equal(plan.console.lockSHA256,digest(read("console/package-lock.json")));
      for (const ref of Object.values(plan.bases)) {
        assert.match(ref,/@sha256:[a-f0-9]{64}$/);
        assert.ok(read("Dockerfile").includes(ref));
      }
      const cpu = platform === "linux/amd64" ? "x64" : "arm64";
      const expected = Object.keys(installed).filter(name => {
        const p = installed[name];
        return (!p.cpu || p.cpu.includes(cpu)) && (!p.os || p.os.includes("linux"));
      }).sort();
      assert.deepEqual(plan.frontend.candidates,expected.map(path => {
        const {version,integrity,optional} = installed[path];
        return {path,version,integrity,optional:optional === true};
      }));
      const consoleExpected = Object.keys(consoleInstalled).filter(name => {
        const p = consoleInstalled[name];
        return !p.inBundle && (!p.cpu || p.cpu.includes(cpu)) && (!p.os || p.os.includes("linux"));
      }).sort();
      assert.deepEqual(plan.console.candidates,consoleExpected.map(path => {
        const {version,integrity,optional} = consoleInstalled[path];
        return {path,version,integrity,optional:optional === true};
      }));
      assert.ok(expected.includes("node_modules/@esbuild/linux-"+cpu));
      assert.equal(plan.go.local.length,2);
      for (const row of plan.go.local)
        assert.equal(row.localTreeSHA256,tree(path.join(src,row.directory)));
      assert.equal(plan.go.modules.length + 2,[...mod.matchAll(/^\t(\S+) (v\S+)/gm)].length);
      for (const row of plan.go.modules) {
        assert.ok(sum.split("\n").includes(row.name+" "+row.version+" "+row.h1));
        assert.ok(sum.split("\n").includes(row.name+" "+row.version+"/go.mod "+row.modH1));
      }
      assert.deepEqual(plan.targets.map(t=>t.platform),["linux/amd64","linux/arm64"]);
      for (const target of plan.targets) {
        const arch = target.platform.split("/")[1];
        assert.equal(target.frpArchiveSHA256,fixture(arch).collect().frp.archivePinSHA256);
      }
      assert.equal(JSON.stringify(plan).includes("https://"),false);
    }
    assert.throws(()=>inputs("linux/x64"));
    put("happy-source-selection.json",bytes);
    const pins = [], files = [], results = [];
    for (const arch of ["amd64","arm64"]) {
      const data = fixture(arch).collect();
      for (const tree of ["frontend","console"]) {
        data[tree].node = "v24.24.0";
        data[tree].builderArch = "x64";
      }
      data.frontend.lockSHA256 = digest(read("web/package-lock.json"));
      data.console.lockSHA256 = digest(read("console/package-lock.json"));
      data.go.modSHA256 = digest(mod);
      data.go.sumSHA256 = digest(sum);
      data.frp.installerSHA256 = digest(read("docker/install-pinned-frp.sh"));
      data.happySHA256 = digest(arch);
      for (const dep of data.go.linked)
        if (dep.localTreeSHA256) dep.localTreeSHA256 = tree(path.join(src,"third_party",dep.name.split("/").at(-1)));
      const result = bindSource(data,src,pin);
      const raw = JSON.stringify(result)+"\n";
      const dir = path.join(reports,"linux_"+arch);
      fs.mkdirSync(dir,{recursive:true});
      const file = path.join(dir,"linux-"+arch+".json");
      fs.writeFileSync(file,raw);
      files.push(file); pins.push(digest(raw)); results.push(result);
    }
    const current = () => verify(src,rev,reports,...pins);
    assert.equal(current().imageVerified,false);
    assert.throws(()=>verify(src,rev,reports,pins[0],pins[0]));
    for (const change of [x=>x.target="linux/amd64",x=>x.source.commit="a".repeat(40),
      x=>x.source.selectionSHA256="a".repeat(64),x=>x.frontend.installed[0].version="0.0.0",
      x=>x.console.installed[0].version="0.0.0",
      x=>x.frp.frpcSHA256="b".repeat(64),x=>x.go.linked.find(d=>d.digest).digest="different",
      x=>x.schema="happy-docker-source-evidence/v1",x=>x.extra="no",x=>x.happySHA256=results[0].happySHA256]) {
      const changed = structuredClone(results[1]);
      change(changed);
      const raw = JSON.stringify(changed)+"\n";
      fs.writeFileSync(files[1],raw);
      assert.throws(()=>verify(src,rev,reports,pins[0],digest(raw)));
    }
    fs.writeFileSync(files[1],JSON.stringify(results[1])+"\n");
    const extra = path.join(reports,"extra");
    fs.writeFileSync(extra,"unselected");
    assert.throws(current);
    fs.unlinkSync(extra);
    assert.equal(current().selectionSHA256,pin);
    const wrong = path.join(reports,"arm64");
    fs.renameSync(path.dirname(files[1]),wrong);
    assert.throws(current);
    fs.symlinkSync(wrong,path.dirname(files[1]),"dir");
    assert.throws(current);
    fs.unlinkSync(path.dirname(files[1]));
    fs.renameSync(wrong,path.dirname(files[1]));
    const entries = JSON.parse(bytes).files;
    assert.throws(()=>manifest(rev,[...entries,["web/.npmrc","100644","0".repeat(40)]]));
    put("internal/extra.go","unselected");
    assert.throws(()=>bindSource({},src,pin));
    fs.unlinkSync(path.join(src,"internal/extra.go"));
    put("cmd/happy/main.go","different");
    assert.throws(()=>bindSource({},src,pin));
    assert.throws(()=>inputs("linux/amd64"));
    git("add","cmd/happy/main.go");
    assert.throws(current);
    // Own one archive and its reviewed fixture revision. No registry,
    // package installation or execution; hash the compressed bytes. Both
    // locks declare this entry, so both must pin the very same bytes.
    const key = "node_modules/@esbuild/linux-x64";
    const tgz = require("node:zlib").gzipSync(Buffer.alloc(1024)); // empty tar
    const owned = "sha512-"+require("node:crypto").createHash("sha512").update(tgz).digest("base64");
    for (const [name, source] of [["web/package-lock.json",lock],["console/package-lock.json",consoleLock]]) {
      const material = structuredClone(source);
      material.packages[key].integrity = owned;
      put(name,JSON.stringify(material));
      git("add",name);
    }
    git("-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","-qm","owned material");
    const approved = git("rev-parse","HEAD");
    const amd = inputs("linux/amd64",approved), arm = inputs("linux/arm64",approved);
    const total = plan => digest(JSON.stringify(plan)+"\n");
    const archive = path.join(fs.realpathSync(tmp),"linux-x64-"+installed[key].version+".tgz");
    fs.writeFileSync(archive,tgz,{mode:0o600});
    const checkArchive = (name=archive,platform="linux/amd64",hash=total(amd),entry=key) => {
      const args = [path.join(__dirname,"docker-source-pair.cjs"),"check-npm-archive",approved,platform,hash,entry,name];
      return JSON.parse(require("node:child_process").execFileSync(process.execPath,args,
        {cwd:src,timeout:30000,stdio:["ignore","pipe","pipe"]}));
    };
    const matched = checkArchive();
    assert.deepEqual(matched,{status:"one-npm-archive-digest-matched",commit:approved,
      selectionSHA256:amd.selectionSHA256,buildPlatform:"linux/amd64",inputsSHA256:total(amd),
      tree:"frontend",lockSHA256:amd.frontend.lockSHA256,candidate:amd.frontend.candidates.find(x=>x.path===key),
      archiveBytes:tgz.length,cacheVerified:false,imageVerified:false});
    assert.throws(()=>checkArchive(archive,"linux/arm64",total(arm)));
    assert.throws(()=>checkArchive(archive,"linux/amd64",amd.frontend.lockSHA256));
    assert.throws(()=>checkArchive(archive,"linux/amd64",""));
    assert.throws(()=>checkArchive(archive,"linux/amd64",total(amd),"node_modules/vue"));
    const other = path.join(tmp,"different.tgz");
    fs.copyFileSync(archive,other);
    assert.throws(()=>checkArchive(fs.realpathSync(other)));
    fs.unlinkSync(other);
    fs.linkSync(archive,other);
    assert.throws(()=>checkArchive());
    fs.unlinkSync(other);
    fs.renameSync(archive,other);
    fs.symlinkSync(other,archive);
    assert.throws(()=>checkArchive());
    fs.unlinkSync(archive);
    fs.renameSync(other,archive);
    const changed = Buffer.from(tgz);
    changed[changed.length-1] ^= 1;
    fs.writeFileSync(archive,changed);
    assert.throws(()=>checkArchive());
    assert.deepEqual(fs.readFileSync(archive),changed);
    fs.writeFileSync(archive,tgz);
    assert.deepEqual(checkArchive(),matched);

    // The console lock owns its entries the same way. An entry unique to it
    // names the console as the only owner of its archive.
    const consoleKey = "node_modules/@tailwindcss/vite";
    const consolePkg = consoleInstalled[consoleKey];
    const consoleMaterial = structuredClone(consoleLock);
    const consoleTgz = require("node:zlib").gzipSync(Buffer.alloc(1024)); // empty tar
    consoleMaterial.packages[consoleKey].integrity =
      "sha512-" + require("node:crypto").createHash("sha512").update(consoleTgz).digest("base64");
    put("console/package-lock.json",JSON.stringify(consoleMaterial));
    git("add","console/package-lock.json");
    git("-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","-qm","owned console material");
    const consoleRev = git("rev-parse","HEAD");
    const consoleInputs = inputs("linux/amd64",consoleRev);
    const consoleTotal = plan => digest(JSON.stringify(plan)+"\n");
    const consoleArchive = path.join(fs.realpathSync(tmp),consoleKey.split("/").at(-1)+"-"+consolePkg.version+".tgz");
    fs.writeFileSync(consoleArchive,consoleTgz,{mode:0o600});
    const consoleArgs = [path.join(__dirname,"docker-source-pair.cjs"),"check-npm-archive",consoleRev,
      "linux/amd64",consoleTotal(consoleInputs),consoleKey,consoleArchive];
    const consoleMatched = JSON.parse(require("node:child_process").execFileSync(process.execPath,consoleArgs,
      {cwd:src,timeout:30000,stdio:["ignore","pipe","pipe"]}));
    assert.equal(consoleMatched.tree,"console");
    assert.equal(consoleMatched.lockSHA256,consoleInputs.console.lockSHA256);
    assert.equal(consoleMatched.candidate.path,consoleKey);

    // Owned files; the real go.sum pin for this module's .mod stays
    // unchanged. Re-pin only the fixture's three-file ZIP in a new revision.
    const moduleName="github.com/google/uuid", version="v1.6.0", prefix=moduleName+"@"+version+"/";
    const goMod="module github.com/google/uuid\n", goSource="package uuid\n";
    const h1="h1:IyWiY45NlBxxU7b3TgcHTw7+3JWfxBMCy8Fc3ICeHO0=";
    const original=amd.go.modules.find(x=>x.name===moduleName && x.version===version);
    put("go.sum",sum.replace(original.h1,h1));
    git("add","go.sum");
    git("-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","-qm","owned module");
    const moduleRev=git("rev-parse","HEAD"), moduleInputs=inputs("linux/amd64",moduleRev);
    const modulePin=total(moduleInputs);
    const folder=path.join(fs.realpathSync(tmp),"@v"), base=path.join(folder,version);
    fs.mkdirSync(folder);
    fs.writeFileSync(base+".mod",goMod);
    const probe=(hash=modulePin,name=moduleName,platform="linux/amd64")=>{
      const args=[path.join(__dirname,"docker-source-pair.cjs"),"check-go-module",moduleRev,platform,hash,name,folder];
      return JSON.parse(require("node:child_process").execFileSync(process.execPath,args,
        {cwd:src,timeout:30000,stdio:["ignore","pipe","pipe"]}));
    };
    // Small ZIP32 with a Go-style descriptor, an empty file, and reverse
    // lexical order. STORE and DEFLATE must give the same content hash.
    const zip=(rows,stored=false)=>{
      const {deflateRawSync,crc32}=require("node:zlib");
      const word=n=>{const b=Buffer.alloc(2);b.writeUInt16LE(n);return b;};
      const long=n=>{const b=Buffer.alloc(4);b.writeUInt32LE(n);return b;};
      const bodies=[],directory=[];
      let offset=0;
      for (const [entry,value,mode=0] of rows) {
        const n=Buffer.from(entry), raw=Buffer.from(value), body=stored?raw:deflateRawSync(raw);
        const head=[word(20),word(stored?0:8),word(stored?0:8),long(0)];
        const info=Buffer.concat([long(crc32(raw)),long(body.length),long(raw.length)]);
        const lengths=[word(n.length),word(0)];
        directory.push(Buffer.concat([long(0x02014b50),word(0x314),...head,info,...lengths,
          Buffer.alloc(6),long(mode*65536),long(offset),n]));
        const local=Buffer.concat([long(0x04034b50),...head,stored?info:Buffer.alloc(12),
          ...lengths,n,body,...(stored?[]:[long(0x08074b50),info])]);
        bodies.push(local);
        offset+=local.length;
      }
      const table=Buffer.concat(directory);
      return Buffer.concat([...bodies,table,long(0x06054b50),long(0),word(rows.length),word(rows.length),
        long(table.length),long(offset),word(0)]);
    };
    const entriesGo=[[prefix+"uuid.go",goSource],[prefix+"go.mod",goMod],[prefix+"empty",""]];
    const zipFile=base+".zip", originalZip=zip(entriesGo);
    fs.writeFileSync(zipFile,originalZip);
    const result=probe();
    assert.deepEqual(result,{status:"one-go-module-digests-matched",commit:moduleRev,buildPlatform:"linux/amd64",
      inputsSHA256:modulePin,module:{...original,h1},cacheVerified:false,imageVerified:false});
    assert.throws(()=>probe(moduleInputs.go.sumSHA256));
    assert.throws(()=>probe(modulePin,moduleName,"linux/arm64"));
    assert.throws(()=>probe(modulePin,"github.com/go-filesystems/smb"));
    assert.throws(()=>probe(modulePin,"github.com/google/go-tpm"));
    fs.writeFileSync(base+".mod",goMod+" ");
    assert.throws(()=>probe());
    fs.writeFileSync(base+".mod",goMod);
    const oversized=Buffer.from(originalZip), central=oversized.readUInt32LE(oversized.length-6);
    oversized.writeUInt32LE(16*1024*1024+1,central+24);
    const descriptorMismatch=Buffer.from(originalZip);
    descriptorMismatch[descriptorMismatch.readUInt32LE(central+20)+30+entriesGo[0][0].length+4]^=1;
    for (const bad of [oversized,descriptorMismatch,zip([...entriesGo,entriesGo[0]]),zip([[prefix+"uuid.go",goSource,0o120777],...entriesGo.slice(1)]),
      zip([[prefix+"uuid.go","package other\n"],...entriesGo.slice(1)]),
      zip([["example.invalid/other@v1.6.0/uuid.go",goSource],...entriesGo.slice(1)]),
      originalZip.subarray(0,-1)]) {
      fs.writeFileSync(zipFile,bad);
      assert.throws(()=>probe());
      assert.deepEqual(fs.readFileSync(zipFile),bad);
    }
    fs.writeFileSync(zipFile,zip(entriesGo,true));
    assert.deepEqual(probe(),result);
    fs.renameSync(zipFile,other);
    fs.symlinkSync(other,zipFile);
    assert.throws(()=>probe());
    fs.unlinkSync(zipFile);
    fs.renameSync(other,zipFile);
    assert.deepEqual(probe(),result);

    if (process.platform==="linux") {
      // Two tiny, separate file-proxy pools plus the two approved local
      // replacements. The .info pins are external, not generated by the CLI.
      const workspace=fs.realpathSync(tmp), outDir=path.join(workspace,"out");
      const pools=["pool-a","pool-b"].map(p=>path.join(workspace,p));
      const review=path.join(workspace,"review.json"), hook=path.join(workspace,"fault.cjs");
      fs.mkdirSync(outDir,{mode:0o700});
      const rows=[moduleName,"example.invalid/tiny"].map((name,i)=>{
        const dir=path.join(pools[i],name,"@v");
        fs.mkdirSync(dir,{recursive:true});
        const key=name+"@"+version+"/go.mod", contents="module "+name+"\n";
        const info=JSON.stringify({Version:version,Time:"2024-01-23T18:54:04Z"});
        const raw=zip([[key,contents]]), stem=path.join(dir,version);
        fs.writeFileSync(stem+".info",info);
        fs.writeFileSync(stem+".mod",contents);
        fs.writeFileSync(stem+".zip",raw);
        const hash=entry=>"h1:"+Buffer.from(digest(digest(contents)+"  "+entry+"\n"),"hex").toString("base64");
        const tag=name+" "+version;
        return {name,stem,contents,info,raw,sums:tag+" "+hash(key)+"\n"+tag+"/go.mod "+hash("go.mod")+"\n"};
      });
      put("go.mod","module happy.local/happy\n\ngo 1.27.5\n\nrequire (\n"+
        "\tgithub.com/go-filesystems/smb v0.22.0\n\tgithub.com/fclairamb/ftpserverlib v0.33.2\n"+
        rows.map(row=>"\t"+row.name+" "+version+"\n").join("")+")\n\n"+
        mod.split("\n").filter(line=>line.startsWith("replace ")).join("\n")+"\n");
      put("go.sum",rows.map(r=>r.sums).join(""));
      git("add","go.mod","go.sum");
      git("-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","-qm","two owned inputs");
      const commit=git("rev-parse","HEAD"), buildPlatform="linux/amd64";
      const inputsSHA256=total(inputs(buildPlatform,commit));
      const approval={schema:"happy-go-proxy/v1",commit,buildPlatform,inputsSHA256,
        locationsSHA256:digest(JSON.stringify([outDir,...pools])),
        modules:rows.map(({name,info},rootIndex)=>({name,version,rootIndex,infoSHA256:digest(info)}))};
      const issue=(doc=approval)=>{
        const body=JSON.stringify(doc)+"\n";
        fs.writeFileSync(review,body,{mode:0o600});
        return digest(body);
      };
      const run=(pin=issue(),sources=pools,fault=false)=>{
        const args=[...(fault?["--require",hook]:[]),path.join(__dirname,"docker-source-pair.cjs"),
          "stage-go-proxy",commit,buildPlatform,inputsSHA256,pin,review,outDir,...sources];
        return JSON.parse(require("node:child_process").execFileSync(process.execPath,args,
          {cwd:src,timeout:30000,stdio:["ignore","pipe","pipe"]}));
      };
      assert.throws(()=>run("0".repeat(64)));
      assert.throws(()=>run(issue(),pools.slice().reverse()));
      for (const modify of [d=>d.modules.pop(),d=>d.modules[1].rootIndex=0,
        d=>d.modules[0].infoSHA256="0".repeat(64),d=>d.commit=rev]) {
        const bad=structuredClone(approval);
        modify(bad);
        assert.throws(()=>run(issue(bad)));
      }
      fs.chmodSync(outDir,0o755);
      assert.throws(()=>run());
      fs.chmodSync(outDir,0o700);
      const last=rows[1];
      for (const info of [last.info.replace(version,"v1.6.1"),last.info.replace("01-23","02-31")]) {
        fs.writeFileSync(last.stem+".info",info);
        const bad=structuredClone(approval);
        bad.modules[1].infoSHA256=digest(info);
        assert.throws(()=>run(issue(bad)));
      }
      fs.writeFileSync(last.stem+".info",last.info);
      fs.writeFileSync(last.stem+".mod",last.contents+" ");
      assert.throws(()=>run());
      fs.writeFileSync(last.stem+".mod",last.contents);
      fs.writeFileSync(last.stem+".zip",originalZip);
      assert.throws(()=>run());
      fs.writeFileSync(last.stem+".zip",last.raw);
      assert.deepEqual(fs.readdirSync(outDir),[]);
      const staged=run(), dest=path.join(outDir,staged.folder);
      assert.match(staged.folder,/^happy-proxy-[a-zA-Z0-9]{6}$/);
      const manifest=fs.readFileSync(path.join(dest,"SHA256SUMS"),"utf8");
      assert.deepEqual(staged,{status:"go-proxy-inputs-staged",commit,buildPlatform,inputsSHA256,
        approvalSHA256:issue(),folder:staged.folder,sumsSHA256:digest(manifest),modules:2,
        cacheVerified:false,imageVerified:false});
      assert.equal(fs.statSync(dest).mode&0o777,0o700);
      const lines=[];
      for (const row of rows) for (const ext of [".mod",".zip",".info"]) {
        const rel=row.name+"/@v/"+version+ext, file=path.join(dest,rel);
        const bytes=fs.readFileSync(row.stem+ext);
        assert.deepEqual(fs.readFileSync(file),bytes);
        assert.equal(fs.statSync(file).mode&0o777,0o600);
        lines.push(digest(bytes)+"  "+rel+"\n");
      }
      assert.equal(manifest,lines.join(""));
      // Replace an input with byte-identical data during the copy. A failure
      // must leave the previous success intact and clean only this attempt.
      const marker=path.join(workspace,"changed");
      fs.writeFileSync(hook,'const fs=require("node:fs"),sync=fs.fsyncSync;\n'+
        'fs.fsyncSync=(fd)=>{fs.fsyncSync=sync;const p='+JSON.stringify(last.stem+".info")+
        ';fs.copyFileSync(p,p+".next");fs.renameSync(p+".next",p);fs.writeFileSync('+
        JSON.stringify(marker)+',"done");return sync(fd)};\n');
      assert.throws(()=>run(issue(),pools,true));
      assert.equal(fs.readFileSync(marker,"utf8"),"done");
      assert.deepEqual(fs.readdirSync(outDir),[staged.folder]);
      assert.equal(fs.readFileSync(path.join(dest,"SHA256SUMS"),"utf8"),manifest);
      assert.notEqual(run().folder,staged.folder);
      put("go.mod",mod);
      git("add","go.mod");
    }

    const damaged = structuredClone(lock);
    delete damaged.packages["node_modules/vue"].integrity;
    const missing = sum.split("\n").filter(l=>!l.startsWith("golang.org/x/crypto ")).join("\n");
    for (const [file,body] of [["web/package-lock.json",JSON.stringify(damaged)],["go.sum",missing]]) {
      put("web/package-lock.json",read("web/package-lock.json"));
      put(file,body);
      git("add","web/package-lock.json","go.sum");
      git("-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","-qm","missing pin");
      assert.throws(()=>inputs("linux/amd64",git("rev-parse","HEAD")));
    }
  } finally { fs.rmSync(tmp,{recursive:true,force:true}); }
});
