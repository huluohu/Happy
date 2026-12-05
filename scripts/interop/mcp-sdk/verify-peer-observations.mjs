import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const [, , providerPath, clientPath] = process.argv;
assert.equal(process.argv.length, 4, 'expected two private offline VM serial logs');
const lines = (path) => readFileSync(path, 'utf8').trim().split(/\r?\n/);
const provider = lines(providerPath);
const client = lines(clientPath);
assert.ok(provider.includes('MCP_OFFICIAL_SDK_READY 1.25.1'));
assert.ok(client.includes('MCP_CLIENT_APPROVAL_DISCONNECT_WITNESSED'));
assert.ok(client.includes('MCP_CLIENT_EXIT:0'));
assert.ok(![...client, ...provider].some((line) => /default via|MCP_FIXTURE_ERROR|owned-sdk-peer-|owned-provider-credential-body/.test(line)));
assert.ok(provider.some((line) => /192\.168\.54\.0\/30 dev eth0.*src 192\.168\.54\.2/.test(line)));
assert.ok(client.some((line) => /192\.168\.54\.0\/30 dev eth0.*src 192\.168\.54\.1/.test(line)));

const records = provider.filter((line) => /^MCP_(OBS|EXECUTED|PROVIDER_INVALIDATED)\b/.test(line));
const remote = (label, method, status) => `MCP_OBS ${label} ${method} ${status} 192.168.54.1`;
const open = (label) => [
  remote(label, 'initialize', 200),
  remote(label, 'notifications/initialized', 202),
  remote(label, 'tools/list', 200),
];
const call = (label) => [
  ...open(label),
  `MCP_EXECUTED ${label} 1`,
  remote(label, 'tools/call', 200),
  remote(label, 'DELETE', 200),
];

assert.deepEqual(records, [
  ...open('A'),
  remote('A', 'DELETE', 200),
  ...call('A'),
  'MCP_PROVIDER_INVALIDATED A',
  remote('A', 'initialize', 401),
  ...call('B'),
]);
console.log('PASS: two separate IPv4 guests; exactly one approved SDK call per credential; provider 401 did not execute a second tool; local removal and restart sent zero additional protected requests');
