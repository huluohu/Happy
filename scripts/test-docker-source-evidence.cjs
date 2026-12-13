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
const mod = read("go.mod"), sum = read("go.sum");
const native = read("scripts/frp-native-supplement.py");
function fixture(arch) {
  const [, archive, frpc, frps] = native.match(new RegExp('"' + arch + '": \\(\\s*"(\\w+)",\\s*\\d+,\\s*"(\\w+)",\\s*"(\\w+)"'));
  const local = {"github.com/fclairamb/ftpserverlib":"ftpserverlib", "github.com/go-filesystems/smb":"smb"};
  const info = {
    GoVersion: "go1.27.4", Path: "happy.local/happy/cmd/happy", Main: {Path:"happy.local/happy"},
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
    "/inputs/go.mod":mod, "/inputs/go.sum":sum, "/inputs/happy.modules":info,
    "/inputs/install-pinned-frp.sh":read("docker/install-pinned-frp.sh"),
  };
  for (const [name, pkg] of Object.entries(installed))
    data[name + "/package.json"] = {name:name.split("node_modules/").at(-1),version:pkg.version};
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
