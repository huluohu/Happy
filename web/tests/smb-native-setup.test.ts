import assert from "node:assert/strict";
import test from "node:test";
import { setExpectedSession } from "../src/api.ts";
import { flush, harness } from "./auth-static-harness.ts";

for (const mode of [
  "fresh",
  "paste-port",
  "paste-management",
  "existing",
  "unknown",
  "switch",
  "hidden",
  "forbidden",
]) {
  test("Native SMB transport setup: " + mode, async (t) => {
    const session = "1".repeat(64),
      owner = "2".repeat(64);
    const original = globalThis.fetch;
    const calls: string[] = [];
    let status =
      mode === "existing"
        ? "existing"
        : mode === "unknown"
          ? "unknown"
          : "disabled";
    const host = harness(async () => {
      throw Error("no writes");
    });
    const mounted = host.mount("SMBNativePanel.vue", {
      active: true,
      session,
      owner,
      locale: "en",
    });
    setExpectedSession(session);
    t.after(() => {
      mounted.app.unmount();
      globalThis.fetch = original;
      setExpectedSession("");
    });
    globalThis.fetch = async (url, init) => {
      calls.push(init?.method + " " + url);
      if (status === "forbidden") return new Response(null, { status: 403 });
      const value =
        status === "disabled"
          ? {
              enabled: false,
              listening: false,
              readOnly: false,
              signingRequired: false,
            }
          : {
              enabled: true,
              listening: true,
              readOnly: true,
              signingRequired: true,
              address: "127.0.0.1:14445",
              share: "happy",
              ...(status !== "unknown" ? { revokeDataAccess: true } : {}),
              ...(status === "dedicated"
                ? { dedicatedAccountTransports: true }
                : {}),
            };
      const body = JSON.stringify(value);
      return new Response(body, {
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(Buffer.byteLength(body)),
        },
      });
    };
    const node = (id: string) =>
      host.nodes().find((n) => n.props["data-testid"] === "native-smb-" + id);
    async function click(id: string) {
      assert.ok(node(id), id);
      await node(id)!.props.onClick();
      await flush();
    }
    async function input(id: string, value: string) {
      node(id)!.props.onInput({ target: { value } });
      await flush();
    }
    const pasteSingleLine = async (id: string, value: string) => {
      const field = node(id)!;
      let prevented = false;
      field.props.onPaste?.({
        clipboardData: { getData: () => value },
        preventDefault() {
          prevented = true;
        },
      });
      if (!prevented)
        field.props.onInput({
          target: { value: value.replace(/[\r\n]/g, "") },
        });
      await flush();
      return prevented;
    };
    const digest = "a1".repeat(32);
    const pin = () => node("setup-pinned");
    const editing = mode === "existing";
    const selected = editing
      ? '"${SMB_PROFILE%/*}/dedicated.candidate.json"'
      : '"$SMB_PROFILE"';
    const parameters =
      "--smb-native-profile=" +
      selected +
      " --smb-native-profile-sha256=" +
      digest;
    assert.ok(!node("setup-new") && !node("setup-edit"));
    await click("read");
    assert.ok(!node("setup-output"));
    if (mode === "unknown") {
      assert.ok(
        !node("setup-new") && !node("setup-edit") && !node("dedicated"),
      );
      return;
    }
    if (mode === "existing") {
      assert.ok(!node("setup-new"));
      await click("setup-edit");
      assert.ok(!node("setup-accounts"));
      assert.ok(
        !node("setup-port") && !node("setup-output") && !node("data-open"),
      );
      await click("setup-generate");
      const stage =
        'happy smb-profile-stage-dedicated --profile="$SMB_PROFILE" --data="$HAPPY_APP_DATA" --management-listen="$HAPPY_HTTPS_LISTEN" --reviewed-profile-sha256="$REVIEWED_SHA256" --candidate=dedicated.candidate.json --confirm-offline-candidate';
      const instructions = new Set();
      for (const locale of [
        "zh-Hans",
        "zh-Hant",
        "lzh-Hant",
        "fr",
        "eo",
        "en",
      ]) {
        mounted.props.locale = locale;
        await flush();
        assert.equal(node("setup-output")!.text, stage);
        const guidance = node("setup-prepare")!.text!;
        assert.ok(
          guidance.includes("REVIEWED_SHA256") &&
            guidance.includes("SMB_PROFILE"),
        );
        instructions.add(guidance);
        assert.equal(
          node("setup-receipt")?.text,
          "smb_dedicated_candidate_staged review_required not_applied",
        );
        assert.ok(
          !host
            .nodes()
            .some((n) =>
              n.text?.includes('"dedicatedAccountTransports": true'),
            ),
        );
        assert.ok(!node("setup-pinned"));
      }
      assert.equal(instructions.size, 6);
      assert.equal(calls.length, 1);
      assert.deepEqual(host.storage, []);
    } else {
      const old = node("setup-new")?.props.onClick;
      await click("setup-new");
      await input("setup-management", "8443");
      for (const port of [
        "8443",
        "0",
        "1023",
        "65536",
        "01445",
        "1445/",
        "1445\n",
      ]) {
        await input("setup-port", port);
        await click("setup-generate");
        assert.ok(!node("setup-output"));
      }
      await input("setup-port", "14445");
      await click("setup-generate");
      const output = node("setup-output")!.text!;
      assert.deepEqual(JSON.parse(output), {
        version: 1,
        directory: "<SMB_SHARE_DIR>",
        credentialFile: "<SMB_CREDENTIAL_INPUT>",
        port: 14445,
        dedicatedAccountTransports: true,
      });
      assert.ok(!output.includes(session) && !output.includes(owner));
      assert.equal(calls.length, 1);
      if (mode === "fresh") {
        const count = () => node("setup-accounts")!;
        assert.equal(String(count()?.props.value), "1");
        for (const locale of [
          "zh-Hans",
          "zh-Hant",
          "lzh-Hant",
          "fr",
          "eo",
          "en",
        ]) {
          mounted.props.locale = locale;
          await flush();
          assert.ok(node("setup-reader-note")?.text, locale);
        }
        for (const value of ["2", "3", "2", "1", "4", "1"]) {
          await input("setup-digest", digest);
          const stale = node("setup-confirm-pin")!.props.onClick;
          await click("setup-confirm-pin");
          assert.equal(pin()?.text, parameters);
          count().props.onChange({ target: { value } });
          await flush();
          assert.ok(!node("setup-output") && !node("setup-digest") && !pin());
          if (value === "4") {
            assert.ok(node("setup-generate")!.props.disabled);
            await click("setup-generate");
            assert.ok(!node("setup-output"));
            count().props.onChange({ target: { value: "3" } });
            await flush();
          }
          await click("setup-generate");
          const readers = [
            "<SMB_READER_1_CREDENTIAL_INPUT>",
            "<SMB_READER_2_CREDENTIAL_INPUT>",
          ].slice(0, Number(value) - 1);
          const expected = readers.length + 1;
          assert.equal(
            node("setup-check")!.text?.replace(/\s+/g, " "),
            'happy smb-profile-check --require-dedicated-account-transports --profile="$SMB_PROFILE" --data="$HAPPY_APP_DATA" --management-listen="$HAPPY_HTTPS_LISTEN"' +
              (expected === 1 ? "" : " --expected-accounts=" + expected),
          );
          assert.deepEqual(JSON.parse(node("setup-output")!.text!), {
            ...JSON.parse(output),
            ...(readers.length ? { readerCredentialFiles: readers } : {}),
          });
          assert.equal(node("setup-digest")!.props.value, "");
          await input("setup-digest", digest);
          stale();
          await flush();
          assert.ok(!pin());
        }
        assert.equal(calls.length, 1);
      }
      await input("setup-management", "14445");
      assert.ok(!node("setup-output"));
      await click("setup-generate");
      assert.ok(!node("setup-output"));
      await input("setup-management", "9443");
      await click("setup-generate");
      if (mode === "paste-port" || mode === "paste-management") {
        const port = mode === "paste-port";
        const field = port ? "setup-port" : "setup-management";
        const valid = port ? "14445" : "9443";
        for (const separator of ["\n", "\r\n", "\r"]) {
          await input("setup-digest", digest);
          await click("setup-confirm-pin");
          assert.equal(pin()?.text, parameters);
          const old = node("setup-confirm-pin")!.props.onClick;
          const blocked = await pasteSingleLine(
            field,
            valid.slice(0, 2) + separator + valid.slice(2),
          );
          assert.ok(!pin() && !node("setup-output") && !node("setup-digest"));
          await click("setup-generate");
          assert.ok(
            !node("setup-output"),
            "line fragments became a valid port",
          );
          assert.ok(blocked);
          assert.equal(node(field)!.props.value, "");
          assert.equal(await pasteSingleLine(field, valid), false);
          await click("setup-generate");
          assert.equal(node("setup-output")!.text, output);
          await input("setup-digest", digest);
          await old();
          await flush();
          assert.ok(!pin());
        }
        await click("setup-confirm-pin");
        assert.equal(pin()?.text, parameters);
        assert.equal(calls.length, 1);
        assert.deepEqual(host.storage, []);
        return;
      }
      if (mode === "switch" || mode === "hidden") {
        await input("setup-digest", digest);
        await click("setup-confirm-pin");
        assert.equal(pin()?.text, parameters);
        if (mode === "switch") mounted.props.owner = "3".repeat(64);
        else host.setVisibility("hidden");
        await flush();
        await old();
        await flush();
        assert.ok(!node("setup-output") && !node("setup-port"));
        assert.ok(!pin() && !node("setup-digest"));
        assert.equal(calls.length, 1);
        host.setVisibility("visible");
        await click("read");
        await old();
        await flush();
        assert.ok(node("setup-new") && !node("setup-port"));
        return;
      }
    }
    assert.equal(calls.length, 1);
    assert.equal(
      node("setup-check")!.text?.replace(/\s+/g, " "),
      "happy smb-profile-check --require-dedicated-account-transports --profile=" +
        selected +
        ' --data="$HAPPY_APP_DATA" --management-listen="$HAPPY_HTTPS_LISTEN"',
    );
    assert.ok(!node("dedicated") && !node("retire"));
    assert.equal(node("setup-sum")?.text, "sha256sum -- " + selected);
    if (!editing) assert.ok(!node("setup-receipt"));
    assert.ok(
      !host.nodes().some((n) => n.text?.includes("--smb-native-profile=")),
    );
    for (const bad of [
      "",
      digest.toUpperCase(),
      digest.slice(1),
      digest + "0",
      digest + "\n",
      digest + "  /private",
      "sha256:" + digest,
      " " + digest,
    ]) {
      await input("setup-digest", bad);
      assert.ok(node("setup-confirm-pin")!.props.disabled);
      await click("setup-confirm-pin");
      assert.ok(!pin());
    }
    await input("setup-digest", digest);
    const stale = node("setup-confirm-pin")!.props.onClick;
    assert.ok(!pin());
    await input("setup-digest", "b".repeat(64));
    await input("setup-digest", digest);
    await stale();
    await flush();
    assert.ok(!pin(), "an old confirm cannot approve a newer digest entry");
    await click("setup-confirm-pin");
    assert.equal(pin()?.text, parameters);
    // A single-line input removes CR/LF before dispatching input. A paste
    // must not splice separate lines into a confirmable profile digest.
    for (const separator of ["\r\n", "\n", "\r"]) {
      const oldConfirm = node("setup-confirm-pin")!.props.onClick;
      const split = digest.slice(0, 32) + separator + digest.slice(32);
      const blocked = await pasteSingleLine("setup-digest", split);
      await click("setup-confirm-pin");
      assert.ok(!pin(), "two clipboard lines cannot create startup arguments");
      assert.ok(blocked && node("setup-confirm-pin")!.props.disabled);
      assert.equal(node("setup-digest")!.props.value, "");
      assert.equal(await pasteSingleLine("setup-digest", digest), false);
      await oldConfirm();
      await flush();
      assert.ok(!pin(), "a replacement digest always requires fresh approval");
      await click("setup-confirm-pin");
      assert.equal(pin()?.text, parameters);
    }
    await input("setup-digest", "e".repeat(64));
    assert.ok(!pin());
    const prior = node("setup-confirm-pin")!.props.onClick;
    if (mode === "fresh") await input("setup-port", "14447");
    await click("setup-generate");
    await input("setup-digest", "e".repeat(64));
    await prior();
    await flush();
    assert.ok(!pin(), "approval tied to the exact template generation");
    await click("setup-confirm-pin");
    assert.ok(pin());
    assert.equal(calls.length, 1);
    assert.deepEqual(host.storage, []);
    status = mode === "forbidden" ? "forbidden" : "dedicated";
    await click("read");
    assert.ok(
      !node("setup-output") && !node("setup-new") && !node("setup-edit"),
    );
    assert.ok(!pin() && !node("setup-digest"));
    assert.equal(!!node("dedicated"), status === "dedicated");
    assert.equal(!!node("retire"), status === "dedicated");
    assert.deepEqual(calls, Array(2).fill("GET /api/smb-local/status"));
    assert.deepEqual(host.storage, []);
  });
}
