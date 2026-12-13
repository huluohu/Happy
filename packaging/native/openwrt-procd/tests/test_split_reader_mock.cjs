/* Runs only project logic in a JS-compatible subset, with fake load/get_all.
 * It is not a stock ucode, native filesystem, ABI or package execution test. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const source = fs.readFileSync(path.join(__dirname, "../files/openwrt-split-uci.uc"), "utf8");
const header = 'import { cursor } from "uci";\n';
assert(source.startsWith(header));
const invoke = new Function("cursor", "type", "exists", "length", "match", "lc", "exit", "print", "getenv", source.slice(header.length));
const A = "80dc07a4-b8e9-4d0c-91ef-1cb709a8d956";
const B = "31cc1034-7667-4a23-81e6-cd8fbbd36510";
const main = { ".type": "happy", ".name": "main", ".anonymous": false };
const split = { ...main, storage: "mounted", mount_uuid: A, user_files_uuid: B };
const terminated = Symbol("exit");
let cases = 0;
function check(saved, effective, expected, canLoad = true, activation = "", endpoint = "16666:http") {
    ++cases;
    let output = "";
    let loadCount = 0;
    let rc = 0;
    const cursor = (...roots) => {
        if (!roots.length)
            return { get_all: (...args) => {
                assert.deepEqual(args, ["happy", "main"]);
                return effective;
            } };
        assert.deepEqual(roots, ["/dev/null", "/dev/null", "/dev/null"]);
        return {
            load: (name) => {
                assert.equal(name, "/proc/self/fd/3");
                ++loadCount;
                return canLoad;
            },
            get_all: (...args) => {
                assert.equal(loadCount, 1);
                assert.deepEqual(args, ["3", "main"]);
                return saved;
            },
        };
    };
    try {
        invoke(cursor, (x) => x == null ? "null" : Array.isArray(x) ? "array" : typeof x,
            (o, k) => Object.hasOwn(o, k), (s) => s.length, (s, p) => s.match(p),
            (s) => s.toLowerCase(),
            (status) => { rc = status; throw terminated; }, (...ss) => { output += ss.join(""); }, (key) => ({
                HAPPY_OPENWRT_REQUIRE_ENABLED: activation, HAPPY_OPENWRT_ENDPOINT: endpoint,
            })[key]);
    } catch (error) {
        if (error !== terminated)
            throw error;
    }
    assert.equal(loadCount, 1);
    assert.deepEqual([rc, output], expected);
}
const legacy = [0, "legacy overlay\n"];
const admitted = [0, "split " + A + " " + B + "\n"];
const refused = [1, ""];
check(main, main, legacy);
check({ ...main, user_files_uuid: "" }, main, legacy);
check(split, split, admitted);
check({ ...split, user_files_uuid: B.toUpperCase() }, split, admitted);
check(split, main, refused);
check(main, split, refused);
check(split, split, refused, false);
check(null, split, refused);
check(main, { ...main, ".type": "other" }, refused);
check(main, { ...main, ".anonymous": true }, refused);
for (const files of [[], [B], [""], 23, false, null, B + "\n", "bad", A])
    check({ ...split, user_files_uuid: files }, split, refused);
check(split, { ...split, mount_uuid: B }, refused);
check(split, { ...split, storage: "overlay" }, refused);
// Committed/effective storage alignment also matters to existing single-disk
// or overlay installs: stale data must not be selected by a pending UCI edit.
const overlay = { ...main, storage: "overlay" };
const mounted = { ...main, storage: "mounted", mount_uuid: A };
check(main, overlay, legacy);
check({ ...main, storage: "" }, overlay, legacy);
check({ ...overlay, mount_uuid: A }, { ...overlay, mount_uuid: B }, legacy);
check(mounted, { ...mounted, mount_uuid: A.toUpperCase(), user_files_uuid: "" }, [0, "legacy mounted " + A + "\n"]);
let failures = [];
for (const [label, saved, effective] of [
    ["mounted-to-overlay", mounted, overlay],
    ["overlay-to-mounted", overlay, mounted],
    ["mounted-uuid-replaced", mounted, { ...mounted, mount_uuid: B }],
    ["mounted-uuid-missing", mounted, { ...mounted, mount_uuid: "" }],
    ["mounted-uuid-list", mounted, { ...mounted, mount_uuid: [A] }],
    ["legacy-mode-list", overlay, { ...overlay, storage: ["overlay"] }],
    ["legacy-unknown-mode", overlay, { ...overlay, storage: "unknown" }],
]) {
    try { check(saved, effective, refused); }
    catch (e) { failures.push(label + ": " + e.message); }
}
assert.equal(failures.length, 0, failures.join("\n"));
// Do not turn a temporary activation into a start or upgrade restart.
const enabled = { ...main, enabled: "1" };
const disabled = { ...main, enabled: "0" };
check(enabled, enabled, legacy, true, "1");
check(disabled, enabled, refused, true, "1");
check(enabled, disabled, refused, true, "1");
check(main, enabled, refused, true, "1");
check(enabled, { ...enabled, enabled: ["1"] }, refused, true, "1");
check({ ...enabled, enabled: 1 }, enabled, refused, true, "1");
check(disabled, enabled, legacy); // Default recovery profile stays as before.
const stopped = [0, "disabled\n"];
check(enabled, disabled, refused, true, "disabled");
check(disabled, disabled, stopped, true, "disabled");
check(disabled, enabled, refused, true, "disabled");
check(disabled, { ...disabled, enabled: ["0"] }, refused, true, "disabled");
check({ ...disabled, enabled: 0 }, disabled, refused, true, "disabled");
check(main, disabled, refused, true, "disabled");
check(disabled, main, refused, true, "disabled");
// Active starts and checks pin the saved, effective and already-loaded endpoint.
const secured = { ...split, enabled: "1", port: "17007", management_transport: "https" };
check(secured, { ...secured, management_transport: "http" }, refused, true, "1", "17007:http");
check(secured, { ...secured, port: "17008" }, refused, true, "1", "17008:https");
check(secured, { ...secured, port: "17008" }, refused, true, "1", "17007:https");
check(secured, secured, refused, true, "1", "17007:http");
check(secured, secured, refused, true, "1", "17008:https");
check(secured, secured, admitted, true, "1", "17007:https");
check(enabled, enabled, refused, true, "1", null);
check(enabled, { ...enabled, port: "16666", management_transport: "http" }, legacy, true, "1");
check({ ...enabled, port: "", management_transport: "" }, enabled, legacy, true, "1");
check(enabled, { ...enabled, management_transport: "https" }, refused, true, "1", "16666:https");
for (const fields of [{port: ["16666"]}, {port: 16666}, {management_transport: ["http"]},
                      {management_transport: null}, {port: "016666"}]) {
    check({ ...enabled, ...fields }, enabled, refused, true, "1");
    check(enabled, { ...enabled, ...fields }, refused, true, "1");
}
check(secured, { ...secured, port: "17008" }, admitted, true, "0", null);
check(disabled, { ...disabled, port: "17008" }, stopped, true, "disabled", null);
// The offline layout command must verify both storage and disabled state.
const parked = { ...secured, enabled: "0" };
check(parked, parked, admitted, true, "plan", "17007:https");
check(parked, secured, refused, true, "plan", "17007:https");
check(secured, parked, refused, true, "plan", "17007:https");
check(parked, { ...parked, user_files_uuid: "" }, refused, true, "plan", "17007:https");
check(parked, parked, refused, true, "plan", "17007:http");
check(disabled, disabled, legacy, true, "plan");
check(main, main, refused, true, "plan");
for (const [layout, result] of [[overlay, legacy], [mounted, [0, "legacy mounted " + A + "\n"]]]) {
    const saved = { ...layout, enabled: "0", management_transport: "https", port: "17007" };
    check(saved, saved, result, true, "plan", "17007:https");
    for (const change of [{ enabled: "1" }, { port: "17008" }, { management_transport: "http" },
        { user_files_uuid: B }]) {
        check(saved, { ...saved, ...change }, refused, true, "plan", "17007:https");
        check({ ...saved, ...change }, saved, refused, true, "plan", "17007:https");
    }
}
console.log(cases + " mocked typed UCI cases passed (not native ucode)");
if (process.argv[2] === "--prepared") {
    const staged = { ...main };
    for (const line of fs.readFileSync(0, "utf8").trimEnd().split("\n")) {
        const field = /^set happy\.main\.([a-z_]+)=([a-z0-9-]+)$/.exec(line);
        assert.ok(field);
        staged[field[1]] = field[2];
    }
    assert.deepEqual(staged, parked);
    check(staged, staged, admitted, true, "plan", "17007:https");
    check(staged, staged, refused, true, "1", "17007:https");
    check(overlay, staged, refused, true, "plan", "17007:https");
    check(staged, staged, refused, true, "plan", "17008:https");
    console.log("Prepared split plan checked (mock UCI)");
}
