"use strict";
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {spawn} = require('node:child_process');
const {once} = require('node:events');

// Load the real driver's helpers without running its browser entrypoint. The
// only replaced boundary is the fixture's JSON stop command; children and their
// exit/signal timing are real. This catches skipping an already-exited failure.
function driver(child) {
  const filename = path.join(__dirname, 'check-visitor-return-browser.cjs');
  const source = fs.readFileSync(filename, 'utf8');
  const helpers = source.slice(0, source.lastIndexOf('\n(async () => {'));
  const context = vm.createContext({require, __dirname, console, setTimeout, clearTimeout,
    process: {argv: ['node', filename, '--source', '0'.repeat(40), '--smoke']}, child});
  vm.runInContext(helpers + `\nfixture = child;
    command = async () => { child.stdin.end(); };
    globalThis.runCleanup = cleanup;
    globalThis.result = report;
  `, context, {filename});
  return context;
}
for (const timing of ['before-cleanup', 'during-cleanup']) {
  for (const outcome of ['zero', 'nonzero', 'signal']) {
    test(`${timing}: ${outcome} final fixture exit is validated`, {timeout: 10000}, async () => {
      const child = spawn(process.execPath, ['-e', `
        process.stdin.resume();
        process.stdin.on('end', () => ${outcome === 'signal' ? "process.kill(process.pid, 'SIGTERM')" : 'process.exit(' + (outcome === 'zero' ? 0 : 7) + ')'});
        process.stdout.write('ready');
      `], {stdio: ['pipe', 'pipe', 'pipe']});
      try {
        await once(child.stdout, 'data');
        if (timing === 'before-cleanup') {
          const exited = once(child, 'exit'); child.stdin.end(); await exited;
        }
        const loaded = driver(child);
        if (outcome === 'zero') {
          await loaded.runCleanup();
          assert.ok(loaded.result.cleanup.includes('Fixture test binary exited 0'));
        } else {
          await assert.rejects(loaded.runCleanup(), outcome === 'signal' ? /Fixture terminated by signal SIGTERM/ : /Fixture exited with code 7/);
        }
      } finally {
        if (child.exitCode === null && child.signalCode === null) {
          const exited = once(child, 'exit'); child.kill('SIGTERM'); await exited;
        }
      }
    });
  }
}
