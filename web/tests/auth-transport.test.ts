import test from "node:test";
import assert from "node:assert/strict";
import { authenticationRequest } from "../src/auth-transport.ts";

test("browser authentication requires shared origin coordination before sending any request", async () => {
  let sent = 0;
  await assert.rejects(
    authenticationRequest(undefined, async () => {
      sent++;
      return true;
    }),
    /login_unavailable/,
  );
  assert.equal(sent, 0);
  const names: string[] = [];
  const result = await authenticationRequest(
    {
      request: async (name, action) => {
        names.push(name);
        return action();
      },
    },
    async () => {
      sent++;
      return 7;
    },
  );
  assert.equal(result, 7);
  assert.equal(sent, 1);
  assert.deepEqual(names, ["happy-auth-transition-v1"]);
});

test("a queued authentication attempt rechecks cancellation when it acquires the shared lock", async () => {
  let acquire!: () => Promise<number>;
  let current = true,
    sent = 0;
  const pending = authenticationRequest(
    {
      request: (_name, action) =>
        new Promise((resolve, reject) => {
          acquire = async () => {
            try {
              const result = await action();
              resolve(result);
              return result as number;
            } catch (error) {
              reject(error);
              throw error;
            }
          };
        }),
    },
    async () => {
      sent++;
      return 1;
    },
    () => current,
  );
  current = false;
  const rejected = assert.rejects(pending, /authentication_superseded/);
  await assert.rejects(acquire(), /authentication_superseded/);
  await rejected;
  assert.equal(sent, 0);
});
