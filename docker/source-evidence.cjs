"use strict";
// Only explicit Docker source-evidence. Never serialize raw BuildInfo, configuration
// or package metadata: only selected lock identities and actual product digests.
const fs = require("node:fs");
const {createHash} = require("node:crypto");
const pins = {
  "amd64": {
    "archive": "daf719b32ca2778770bb92955e231a07414d754378b9af328aa2642862479804",
    "frpc": "522352244a4872beaa0ad6fa136c8cc8d2e993e72bcf49f9c8a1d9683770d80e",
    "frps": "4ad311e0630cf12945041143b926f515458836e896ff93c253d43c98cf304b89"
  },
  "arm64": {
    "archive": "02180b857480302fd934e9ddbd50fe2f73229f99062f88756abc6de9df5e95cf",
    "frpc": "b92f35651f25c45a414542d72150474688b6320af03192febcb418e0b4cf2644",
    "frps": "07d0a010dc60ba759d857365307a89dce1df215c5cdddee92ce355140461bf18"
  }
};
const forks = new Map([
  ["github.com/fclairamb/ftpserverlib", "third_party/ftpserverlib"],
  ["github.com/go-filesystems/smb", "third_party/smb"],
]);

function check(ok) {
  if (!ok) throw new Error("inconsistent source-build evidence");
}

function report(arch, file, tree) {
  check(arch === "amd64" || arch === "arm64");
  // Both frontends are product source: the old console is read from the
  // report stage's working directory, the new one from its mounted tree.
  function npmTree(lockPath, base) {
    const lock = file(lockPath);
    const packages = lock.json().packages;
    const installed = file(base + "node_modules/.package-lock.json").json().packages;
    const npm = [];
    for (const path of Object.keys(installed).sort()) {
      if (!path) continue;
      check(/^(?:node_modules\/(?:@[a-zA-Z0-9_-]+\/)?[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\/?)+$/.test(path));
      const name = path.split("node_modules/").at(-1);
      const {version, integrity, resolved} = packages[path];
      const manifest = file(base + path + "/package.json").json();
      check(manifest.name === name && manifest.version === version
        && ["version", "integrity", "resolved"].every(k => installed[path][k] === packages[path][k]));
      // A bundled dependency ships inside its parent's pinned tarball: it has
      // no registry address of its own, so the parent's integrity covers it.
      if (packages[path].inBundle) {
        check(integrity === undefined && resolved === undefined);
        npm.push({path, version});
        continue;
      }
      check(/^\d+\.\d+\.\d+(?:[-+][a-zA-Z0-9.-]+)?$/.test(version)
        && /^sha512-[a-zA-Z0-9+/]{86}==$/.test(integrity)
        && resolved === "https://registry.npmjs.org/" + name + "/-/" + name.split("/").at(-1) + "-" + version + ".tgz");
      npm.push({path, version, integrity});
    }
    const root = packages[""];
    for (const name of Object.keys({...root.dependencies, ...root.devDependencies}))
      check(Object.hasOwn(installed, "node_modules/" + name));
    check(npm.length > 0);
    return {node: process.version, builderArch: process.arch, lockSHA256: lock.sha, installed: npm};
  }
  const frontend = npmTree("package-lock.json", "");
  const consoleSection = npmTree("/console/package-lock.json", "/console/");

  const info = file("/inputs/happy.modules").json();
  check(info.GoVersion === "go1.27.5" && info.Path === "happy.local/happy/cmd/happy"
    && info.Main.Path === "happy.local/happy");
  for (const [key, value] of [["GOOS","linux"], ["GOARCH",arch], ["CGO_ENABLED","0"]]) {
    const settings = info.Settings.filter(s => s.Key === key);
    check(settings.length === 1 && settings[0].Value === value);
  }
  const mod = file("/inputs/go.mod"), sum = file("/inputs/go.sum");
  const sums = new Set(sum.text().split("\n"));
  const seen = new Set();
  const linked = info.Deps.map(({Path: name, Version: version, Sum: digest, Replace: replacement}) => {
    check(/^[a-zA-Z0-9_./-]+$/.test(name) && /^v[a-zA-Z0-9.+-]+$/.test(version)
      && !seen.has(name));
    seen.add(name);
    if (forks.has(name)) {
      const dir = forks.get(name);
      check(replacement && (replacement.Path === "./" + dir || replacement.Path === dir));
      return {name, version, localTreeSHA256: tree("/inputs/" + dir)};
    }
    check(!replacement && /^h1:[a-zA-Z0-9+/]{43}=$/.test(digest)
      && sums.has(name + " " + version + " " + digest));
    return {name, version, digest};
  });
  for (const name of forks.keys()) check(seen.has(name));

  const pin = pins[arch];
  const installer = file("/inputs/install-pinned-frp.sh");
  check(installer.text().includes(arch + ":*) sum=" + pin.archive + " ;;")
    && installer.text().includes("\nversion=0.72.0\n"));
  for (const program of ["frpc", "frps"])
    check(file("/products/frp/usr/local/libexec/happy/" + program).sha === pin[program]);
  const license = file("/products/frp/usr/share/doc/happy/licenses/frp-Apache-2.0.txt").sha;
  check(license === "c6596eb7be8581c18be736c846fb9173b69eccf6ef94c5135893ec56bd92ba08");
  return {
    schema: "happy-docker-source-evidence/v1", target: "linux/" + arch,
    happySHA256: file("/products/happy").sha,
    frontend, console: consoleSection,
    go: {version: info.GoVersion, modSHA256: mod.sha, sumSHA256: sum.sha, linked},
    frp: {source: "https://github.com/fatedier/frp/releases/download/v0.72.0/frp_0.72.0_linux_" + arch + ".tar.gz",
      archivePinSHA256: pin.archive, installerSHA256: installer.sha, frpcSHA256: pin.frpc, frpsSHA256: pin.frps,
      licenseSHA256: license},
  };
}

function regular(path, dir = false) {
  for (let parent = path; parent && parent !== "/"; parent = require("node:path").dirname(parent)) {
    if (parent === ".") break;
    const stat = fs.lstatSync(parent);
    check(parent === path && !dir ? stat.isFile() : stat.isDirectory());
  }
}
function digest(bytes) { return createHash("sha256").update(bytes).digest("hex"); }
function file(path) {
  regular(path);
  const bytes = fs.readFileSync(path);
  return {sha: digest(bytes), text: () => bytes.toString(), json: () => JSON.parse(bytes)};
}
function tree(path) {
  regular(path, true);
  const files = [];
  function collect(prefix) {
    for (const item of fs.readdirSync(path + "/" + prefix, {withFileTypes: true})) {
      const name = prefix + item.name;
      if (item.isDirectory()) collect(name + "/");
      else { check(item.isFile()); files.push(name); }
    }
  }
  collect("");
  files.sort();
  check(files.includes("go.mod") && files.includes("UPSTREAM.patch") && files.some(name => name.endsWith(".go")));
  return digest(JSON.stringify(files.map(name => [name, file(path + "/" + name).sha])));
}
// The builder may exclude the recipe files from a context bind. Bind their
// Git identities separately; never say these two were read from the mount.
const recipe = ["Dockerfile", ".dockerignore"];
const fixed = ["go.mod", "go.sum", "docker/source-evidence.cjs", "docker/install-pinned-frp.sh"];
const roots = ["cmd", "internal", "third_party", "web", "console"];
function selected(name) {
  if (recipe.includes(name) || fixed.includes(name)) return true;
  if (!roots.includes(name.split("/")[0])) return false;
  check(!/[\0-\x1f\\]/.test(name));
  const parts = name.split("/");
  if (/^(?:web|console)\/(node_modules|dist)(\/|$)/.test(name)
      || parts.some(p => /^(\.env(\..*)?|access-token|state\.json.*|.*\.(pem|key|pfx|p12))$/.test(p))) return false;
  check(parts.every(p => p && ![".", "..", ".git", ".npmrc", ".netrc", "node_modules"].includes(p)));
  return true;
}
function manifest(commit, entries) {
  check(typeof commit === "string" && /^[a-f0-9]{40}$/.test(commit));
  const files = entries.filter(([p]) => selected(p)).sort(([a],[b]) => a < b ? -1 : a > b ? 1 : 0);
  check(files.every(([p,m,id],i) => (i === 0 || files[i-1][0] !== p)
    && ["100644","100755"].includes(m) && /^[a-f0-9]{40}$/.test(id)));
  const names = new Set(files.map(([p]) => p));
  for (const name of [...recipe, ...fixed, "web/package-lock.json", "web/package.json", "web/embed.go",
    "console/package-lock.json", "console/package.json", "console/embed.go",
    "cmd/happy/main.go", "internal/core/service_bulk_stop.go", ...Array.from(forks.values(),d => d+"/go.mod")])
    check(names.has(name));
  return JSON.stringify({schema:"happy-source-selection/v1", commit, files}) + "\n";
}
function bindSource(base, root, pin) {
  const path = root + "/happy-source-selection.json";
  regular(path);
  check(/^[a-f0-9]{64}$/.test(pin) && fs.statSync(path).size <= 4 << 20);
  const bytes = fs.readFileSync(path);
  check(digest(bytes) === pin);
  const {commit, files} = JSON.parse(bytes);
  check(manifest(commit, files) === bytes.toString());
  const approved = new Map(files.map(row => [row[0],row]));
  function inspect(name) {
    const abs = root+"/"+name;
    regular(abs);
    const mode = fs.lstatSync(abs).mode & 0o7777;
    const row = approved.get(name);
    check(row && mode === (row[1] === "100755" ? 0o755 : 0o644));
    const data = fs.readFileSync(abs);
    check(createHash("sha1").update("blob "+data.length+"\0").update(data).digest("hex") === row[2]);
    approved.delete(name);
  }
  function walk(dir) {
    regular(root+"/"+dir, true);
    for (const item of fs.readdirSync(root+"/"+dir, {withFileTypes:true})) {
      const name = dir+"/"+item.name;
      check(selected(name));
      if (item.isDirectory()) {
        check(files.some(([p]) => p.startsWith(name+"/")));
        walk(name);
      } else { check(item.isFile()); inspect(name); }
    }
  }
  for (const name of recipe) approved.delete(name);
  for (const name of fixed) inspect(name);
  for (const dir of roots) walk(dir);
  check(approved.size === 0);
  return {...base, schema:"happy-docker-source-evidence/v2", source:{commit, selectionSHA256:pin}};
}
if (require.main === module) {
  try {
    const pin = process.argv[3];
    const bound = pin ? bindSource({},"/context",pin) : {};
    console.log(JSON.stringify({...report(process.argv[2], file, tree), ...bound}));
  } catch { console.error("invalid Docker source evidence"); process.exitCode = 1; }
}
module.exports = {report, file, tree, manifest, bindSource, pins, forks, digest, check};
