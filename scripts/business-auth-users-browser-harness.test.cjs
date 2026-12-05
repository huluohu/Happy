"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { spawn } = require("node:child_process");
const { once } = require("node:events");
const filename = path.join(__dirname, "check-business-auth-users-browser.cjs");
const source = fs.readFileSync(filename, "utf8");
const prefix = source.slice(0, source.lastIndexOf("\n(async () => {"));
function load(selector, child, stop = async () => {}) {
  const context = vm.createContext({
    require: (name) =>
      name === "node:fs" ? { ...fs, writeFileSync() {} } : require(name),
    __dirname,
    console,
    setTimeout,
    clearTimeout,
    process: {
      argv: [
        "node",
        filename,
        "--source",
        "0".repeat(40),
        ...(selector === undefined ? [] : ["--case", selector]),
      ],
      env: process.env,
    },
    child,
    stop,
  });
  vm.runInContext(
    prefix +
      `
    fixture = child;
    control = stop;
    until = async (fn, label) => {
      const end = Date.now() + 40;
      while (Date.now() < end) { if (await fn()) return true; await sleep(2); }
      throw Error("Timed out: " + label);
    };
    globalThis.recordExit = (code, signal) => { fixtureExit = {code, signal}; };
    globalThis.cleanup = cleanupFixture;
    globalThis.runCase = caseRun;
    globalThis.result = report;
  `,
    context,
    { filename },
  );
  if (child) {
    child.on?.("exit", context.recordExit);
    if (child.exitCode !== null || child.signalCode !== null)
      context.recordExit(child.exitCode, child.signalCode);
  }
  return context;
}
test("unknown and empty case selectors reject before setup", () => {
  for (const selector of ["does-not-exist", "matrix/no-such-locale", ""])
    assert.throws(() => load(selector), /Unknown --case selector/);
});
test("matrix and locale prefixes preserve matching selection", async () => {
  for (const [selector, expected] of [
    ["matrix", 24],
    ["matrix/en", 4],
    ["matrix/en/jize", 1],
  ]) {
    const h = load(selector);
    for (const locale of ["zh-Hans", "zh-Hant", "lzh-Hant", "en", "fr", "eo"])
      for (const theme of ["molin", "jize", "cangqiu", "yaolu"])
        await h.runCase(`matrix/${locale}/${theme}`, async () => {});
    await h.runCase("create-two-basic", async () =>
      assert.fail("unselected case ran"),
    );
    assert.equal(h.result.cases.length, expected);
  }
});
for (const timing of ["before-cleanup", "during-cleanup"])
  for (const outcome of ["zero", "nonzero", "signal"])
    test(
      `${timing}: ${outcome} fixture exit must be definite and validated`,
      { timeout: 5000 },
      async () => {
        const child = spawn(
          process.execPath,
          [
            "-e",
            `
        process.stdin.resume();
        process.stdin.on('end', () => ${outcome === "signal" ? "process.kill(process.pid, 'SIGTERM')" : `process.exit(${outcome === "zero" ? 0 : 7})`});
        process.stdout.write('ready');
      `,
          ],
          { stdio: ["pipe", "pipe", "pipe"] },
        );
        try {
          await once(child.stdout, "data");
          if (timing === "before-cleanup") {
            const exited = once(child, "exit");
            child.stdin.end();
            await exited;
          }
          const h = load(undefined, child, async (action) => {
            if (action === "stop") child.stdin.end();
          });
          if (outcome === "zero")
            await h.cleanup({ graceMs: 200, signalMs: 200 });
          else
            await assert.rejects(
              h.cleanup({ graceMs: 200, signalMs: 200 }),
              /did not exit successfully/,
            );
          const exit = h.result.cleanup.find(
            (entry) => typeof entry === "object" && "fixtureExit" in entry,
          ).fixtureExit;
          assert.equal(exit.code, child.exitCode);
          assert.equal(exit.signal, child.signalCode);
        } finally {
          if (child.exitCode === null && child.signalCode === null) {
            const exited = once(child, "exit");
            child.kill("SIGTERM");
            await exited;
          }
        }
      },
    );
test(
  "graceful timeout waits for confirmed delayed SIGTERM exit",
  { timeout: 5000 },
  async () => {
    const child = spawn(
      process.execPath,
      [
        "-e",
        `
    process.stdin.resume();
    process.on('SIGTERM', () => setTimeout(() => process.exit(0), 80));
    process.stdout.write('ready');
  `,
      ],
      { stdio: ["pipe", "pipe", "pipe"] },
    );
    try {
      await once(child.stdout, "data");
      const h = load(undefined, child, async () => {});
      await h.cleanup({ graceMs: 40, signalMs: 300 });
      assert.equal(
        child.exitCode,
        0,
        "cleanup returned before owned fixture exit",
      );
      assert.equal(
        h.result.cleanup.find(
          (e) => typeof e === "object" && "fixtureExit" in e,
        ).fixtureExit.code,
        0,
      );
    } finally {
      if (child.exitCode === null && child.signalCode === null) {
        const exited = once(child, "exit");
        child.kill("SIGTERM");
        await exited;
      }
    }
  },
);
for (const behavior of [
  "signal-false",
  "signal-throws",
  "never-exits",
  "control-never-resolves",
])
  test(
    `bounded cleanup rejects ${behavior} and records unknown exit`,
    { timeout: 2000 },
    async () => {
      const child = {
        exitCode: null,
        signalCode: null,
        kill() {
          if (behavior === "signal-throws") throw Error("signal refused");
          return behavior !== "signal-false";
        },
      };
      const h = load(
        undefined,
        child,
        behavior === "control-never-resolves"
          ? () => new Promise(() => {})
          : async () => {},
      );
      await assert.rejects(
        h.cleanup({ graceMs: 10, signalMs: 10 }),
        /signal|confirmed.*exit/i,
      );
      assert.equal(
        h.result.cleanup.find(
          (e) => typeof e === "object" && "fixtureExit" in e,
        ).fixtureExit,
        null,
      );
    },
  );
