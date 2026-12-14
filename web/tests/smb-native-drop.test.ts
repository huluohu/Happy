import assert from "node:assert/strict";
import test from "node:test";
import { setExpectedSession } from "../src/api.ts";
import { flush, harness } from "./auth-static-harness.ts";

for (const mode of ["retire", "data", "setup"]) {
  test(
    "Native SMB rejects ambiguous drops before input: " + mode,
    async (t) => {
      const session = "1".repeat(64),
        owner = "2".repeat(64);
      const original = globalThis.fetch;
      const seen: string[] = [];
      const host = harness(async () => assert.fail("unexpected request"));
      const view = host.mount("SMBNativePanel.vue", {
        active: true,
        session,
        owner,
        locale: "en",
      });
      setExpectedSession(session);
      t.after(() => {
        view.app.unmount();
        globalThis.fetch = original;
        setExpectedSession("");
      });
      const data = mode === "data";
      const review = "1900000000." + "3".repeat(64);
      globalThis.fetch = async (url, init) => {
        const route = String(url).split("/").at(-1)!;
        seen.push(route);
        const respond = (payload: unknown, status = 200) => {
          const body = JSON.stringify(payload);
          return new Response(body, {
            status,
            headers: {
              "Content-Type": "application/json",
              "Content-Length": String(Buffer.byteLength(body)),
            },
          });
        };
        if (route === "status")
          return respond(
            mode === "setup"
              ? {
                  enabled: false,
                  listening: false,
                  readOnly: false,
                  signingRequired: false,
                }
              : {
                  enabled: true,
                  listening: true,
                  dedicatedAccountTransports: true,
                  revokeDataAccess: true,
                  readOnly: true,
                  signingRequired: true,
                  share: "happy",
                  address: "127.0.0.1:1445",
                },
          );
        assert.equal(
          String(url),
          "/api/smb-local/" +
            (data ? "revoke-data-access/" : "retire/") +
            route,
        );
        assert.deepEqual(
          JSON.parse(String(init?.body)),
          route === "execute"
            ? {
                account: "alpha",
                review,
                ...(data
                  ? { confirmDataOnlyUntilRestart: true }
                  : { confirmUntilRestart: true }),
              }
            : { account: "alpha" },
        );
        if (route === "preview") return respond({ review });
        return respond(
          {
            state: route === "execute" ? "pending" : "settled",
            untilRestart: true,
            ...(data ? { operation: "revoke-data-access" } : {}),
          },
          route === "execute" ? 202 : 200,
        );
      };
      const node = (id: string) =>
        host.nodes().find((n) => n.props["data-testid"] === "native-smb-" + id);
      async function click(id: string) {
        await node(id)!.props.onClick();
        await flush();
      }
      async function type(id: string, value: string) {
        node(id)!.props.onInput({ target: { value } });
        await flush();
      }
      // Only uncancelled text reaches a single-line input, with CR/LF removed.
      async function drop(id: string, value: string | null, throws = false) {
        let blocked = false;
        const field = node(id)!;
        field.props.onDrop?.({
          dataTransfer:
            value === null
              ? null
              : {
                  getData: (kind: string) => {
                    assert.equal(kind, "text/plain");
                    if (throws) throw Error("unavailable");
                    return value;
                  },
                },
          preventDefault() {
            blocked = true;
          },
        });
        if (!blocked && value !== null)
          await type(id, value.replace(/[\r\n]/g, ""));
        await flush();
        return blocked;
      }
      await click("read");
      if (mode === "setup") {
        await click("setup-new");
        await type("setup-port", "14445");
        await type("setup-management", "8443");
        for (const id of ["setup-port", "setup-management"]) {
          await click("setup-generate");
          assert.ok(node("setup-output"));
          assert.equal(await drop(id, "14\n445"), true);
          await click("setup-generate");
          assert.ok(!node("setup-output"));
          assert.equal(
            await drop(id, id === "setup-port" ? "14445" : "8443"),
            false,
          );
        }
        await click("setup-generate");
        const digest = "a".repeat(64);
        await type("setup-digest", digest);
        const stale = node("setup-confirm-pin")!.props.onClick;
        await click("setup-confirm-pin");
        assert.ok(node("setup-pinned"));
        assert.equal(
          await drop(
            "setup-digest",
            digest.slice(0, 32) + "\r\n" + digest.slice(32),
          ),
          true,
        );
        assert.ok(
          !node("setup-pinned") && node("setup-confirm-pin")!.props.disabled,
        );
        assert.equal(await drop("setup-digest", digest), false);
        await stale();
        await flush();
        assert.ok(!node("setup-pinned"));
        await click("setup-confirm-pin");
        assert.ok(node("setup-pinned"));
        assert.equal(await drop("setup-digest", null), true);
        assert.ok(!node("setup-pinned"));
        assert.deepEqual(seen, ["status"]);
        return;
      }
      await click(data ? "data-open" : "retire");
      const prefix = data ? "data-" : "";
      const field = prefix + "account";
      await type(field, "alpha");
      await click(prefix + "review");
      const stale = node(prefix + "confirm")!.props.onClick;
      for (const bad of ["br\navo", "br\ravo", "br\r\navo", "", null]) {
        assert.equal(await drop(field, bad), true);
        assert.ok(!node(prefix + "confirm"));
        assert.ok(
          node(prefix + "review")!.props.disabled &&
            node(prefix + "receipt")!.props.disabled,
        );
      }
      assert.equal(await drop(field, "bravo", true), true);
      await stale();
      await flush();
      assert.deepEqual(seen, ["status", "preview"]);
      assert.equal(await drop(field, "alpha"), false);
      await click(prefix + "review");
      await click(prefix + "confirm");
      for (const expected of ["pending", "settled"]) {
        assert.equal(await drop(field, "br\nave"), true);
        assert.equal(node(field)!.props.value, "alpha");
        assert.ok(
          node(prefix + "recheck") &&
            !node(prefix + "review") &&
            !node(prefix + "confirm"),
        );
        if (expected === "pending") await click(prefix + "receipt");
      }
      assert.deepEqual(seen, [
        "status",
        "preview",
        "preview",
        "execute",
        "receipt",
      ]);
    },
  );
}
