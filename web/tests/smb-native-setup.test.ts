import assert from "node:assert/strict";
import test from "node:test";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdtempSync,
  symlinkSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setExpectedSession } from "../src/api.ts";
import { flush, harness } from "./auth-static-harness.ts";

const command =
  '[[ "$HAPPY_BIN" == /* && -f "$HAPPY_BIN" && -x "$HAPPY_BIN" && ! -L "$HAPPY_BIN" ]] && "$HAPPY_BIN"';

for (const mode of [
  "fresh",
  "paste-port",
  "paste-management",
  "existing",
  "offline-handoff",
  "reserved-name",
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
      mode === "existing" ||
      mode === "offline-handoff" ||
      mode === "reserved-name"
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
    const editing =
      mode === "existing" ||
      mode === "offline-handoff" ||
      mode === "reserved-name";
    const stem = mode === "reserved-name" ? "Archive_2-Run" : "dedicated";
    const selected = editing
      ? '"${SMB_PROFILE%/*}/' + stem + '.candidate.json"'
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
    if (editing) {
      assert.ok(!node("setup-new"));
      await click("setup-edit");
      assert.ok(!node("setup-accounts"));
      assert.ok(
        !node("setup-port") && !node("setup-output") && !node("data-open"),
      );
      if (mode === "reserved-name") {
        // The default may be the original itself or another retained candidate.
        const field = "setup-candidate";
        assert.ok(node(field));
        assert.equal(node(field)!.props.value, "dedicated");
        await click("setup-generate");
        await input("setup-digest", digest);
        await click("setup-confirm-pin");
        assert.ok(pin());
        const previous = node("setup-confirm-pin")!.props.onClick;
        await input(field, stem);
        assert.ok(
          !pin() &&
            !node("setup-output") &&
            !node("setup-sum") &&
            !node("setup-check"),
        );
        await click("setup-generate");
        assert.equal(node("setup-digest")!.props.value, "");
        await previous();
        await flush();
        assert.ok(!pin());
        for (const bad of [
          "",
          "_a",
          "-a",
          ".",
          "a.candidate.json",
          "folder/file",
          "a b",
          "a$",
          "a'",
          "a;",
          "a\n",
          "不支持",
          "a".repeat(65),
        ]) {
          await input(field, bad);
          assert.ok(node("setup-generate")!.props.disabled, bad);
          await click("setup-generate");
          assert.ok(!node("setup-output") && !node("setup-digest") && !pin());
        }
        for (const valid of ["1", "A".repeat(64)]) {
          await input(field, valid);
          await click("setup-generate");
          assert.ok(
            node("setup-output")!.text?.includes(
              "--candidate=" + valid + ".candidate.json ",
            ),
          );
        }
        assert.equal(await pasteSingleLine(field, "cut\nname"), true);
        assert.ok(!node("setup-output"));
        await input(field, stem);
      }
      await click("setup-generate");
      const stage =
        command +
        ' smb-profile-stage-dedicated --profile="$SMB_PROFILE" --data="$HAPPY_APP_DATA" --management-listen="$HAPPY_HTTPS_LISTEN" --reviewed-profile-sha256="$REVIEWED_SHA256" --candidate=' +
        stem +
        ".candidate.json --confirm-offline-candidate";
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
        assert.ok(node("setup-candidate-help")?.text);
        const guidance = node("setup-prepare")!.text!;
        assert.ok(
          guidance.includes("REVIEWED_SHA256") &&
            guidance.includes("SMB_PROFILE"),
        );
        const binHelp = node("setup-binary")!.text!;
        assert.match(binHelp, /HAPPY_BIN/);
        assert.match(binHelp, /happy\.service/);
        instructions.add(binHelp);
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
        assert.ok(node("setup-pair-help")?.text?.includes("CANDIDATE_SHA256"));
        assert.equal(
          node("setup-pair-receipt")?.text,
          "smb_dedicated_pair_matches approval_not_checked listeners_not_checked",
        );
        assert.ok(node("setup-offline-pin")!.text?.includes(selected));
      }
      assert.equal(instructions.size, 6);
      if (mode === "offline-handoff") {
        const checkPair = node("setup-check")!.text!.replace(/\s+/g, " ");
        const saved = node("setup-offline-pin")?.text;
        host.setVisibility("hidden");
        await flush();
        assert.ok(!node("setup-confirm-pin") && !node("setup-digest"));
        assert.ok(saved, "no saved way to generate flags after Happy stops");
        if (process.platform !== "linux" || process.getuid?.() === 0) return;
        const dir = mkdtempSync(join(tmpdir(), "happy-smb-"));
        t.after(() => rmSync(dir, { recursive: true, force: true }));
        const source = join(dir, "old.json");
        const copy = join(dir, "dedicated.candidate.json");
        const sha = (v: string) => createHash("sha256").update(v).digest("hex");
        writeFileSync(source, "original");
        writeFileSync(copy, "candidate");
        const reviewed = sha("candidate");
        // Only the offline admission command is substituted. Real Bash and
        // sha256sum consume the text saved from the mounted panel.
        const approved = join(dir, "reviewed happy");
        const trap = join(dir, "happy");
        const link = join(dir, "link");
        symlinkSync(approved, link);
        writeFileSync(trap, '#!/bin/bash\n: > "$MARK"\nexit 3\n', {
          mode: 0o700,
        });
        const receipt =
          "smb_dedicated_pair_matches approval_not_checked listeners_not_checked";
        writeFileSync(
          approved,
          [
            "#!/bin/bash",
            "if [[ $1 == smb-profile-stage-dedicated ]]; then",
            '  [[ $# == 7 && $2 == "--profile=$SMB_PROFILE" &&',
            "     $3 == --data=/app && $4 == --management-listen=127.0.0.1:8443 &&",
            '     $5 == "--reviewed-profile-sha256=$REVIEWED_SHA256" &&',
            "     $6 == --candidate=dedicated.candidate.json && $7 == --confirm-offline-candidate ]] || exit 2",
            "  echo staged; exit 0",
            "fi",
            "[[ $# == 8 && $1 == smb-profile-check &&",
            "  $2 == --require-dedicated-account-transports &&",
            '  $3 == "--profile=$COPY" && $4 == --data=/app &&',
            "  $5 == --management-listen=127.0.0.1:8443 &&",
            '  $6 == "--original-profile=$SMB_PROFILE" &&',
            '  $7 == "--original-sha256=$REVIEWED_SHA256" &&',
            '  $8 == "--candidate-sha256=$EXPECTED" ]] || exit 2',
            'case "$CHECK" in',
            "  legacy) echo smb_profile_snapshot_verified; exit 0;;",
            "  silent) exit 0;;",
            "esac",
            "echo " + receipt,
            'exit "$CHECK"',
          ].join("\n"),
          { mode: 0o700 },
        );
        const run = (
          input: string,
          check = "0",
          path = source,
          bin = approved,
          snippet = saved,
        ) =>
          spawnSync("bash", ["--noprofile", "--norc", "-c", snippet], {
            input,
            encoding: "utf8",
            env: {
              PATH: dir + ":/usr/bin:/bin",
              MARK: join(dir, "unexpected"),
              HAPPY_BIN: bin,
              CANDIDATE_SHA256: reviewed,
              COPY: copy,
              EXPECTED: reviewed,
              CHECK: check,
              HAPPY_APP_DATA: "/app",
              HAPPY_HTTPS_LISTEN: "127.0.0.1:8443",
              SMB_PROFILE: path,
              REVIEWED_SHA256: sha("original"),
            },
          });
        const yes = reviewed + "\nREVIEWED\n";
        assert.equal(run("", "0", source, approved, stage).stdout, "staged\n");
        assert.equal(
          run("", "0", source, approved, checkPair).stdout,
          receipt + "\n",
        );
        for (const snippet of [stage, checkPair, saved]) {
          for (const bad of [
            "",
            "happy",
            link,
            source,
            dir,
            join(dir, "absent"),
          ]) {
            const failed = run(yes, "0", source, bad, snippet);
            assert.notEqual(failed.status, 0);
            assert.equal(failed.stdout, "");
          }
        }
        const ok = run(yes);
        assert.equal(existsSync(join(dir, "unexpected")), false);
        assert.equal(ok.status, 0, ok.stderr);
        assert.equal(
          ok.stdout,
          "--smb-native-profile=" +
            copy +
            " --smb-native-profile-sha256=" +
            reviewed +
            "\n",
        );
        for (const result of [
          run(yes, "1"),
          run(yes, "legacy"),
          run(yes, "silent"),
          run(yes, "0", dir + "/bad;path"),
          run(yes, "0", "relative.json"),
          run(yes, "0", dir + "/../old.json"),
          run(yes, "0", copy),
          run(reviewed + "\n"),
          run(reviewed + "\nno\n"),
          run(sha("original") + "\nREVIEWED\n"),
          run(sha("unreviewed") + "\nREVIEWED\n"),
        ]) {
          assert.notEqual(result.status, 0);
          assert.equal(result.stdout, "");
        }
        for (const [path, before] of [
          [source, "original"],
          [copy, "candidate"],
        ]) {
          writeFileSync(path, "changed");
          const failed = run(yes);
          assert.notEqual(failed.status, 0);
          assert.equal(failed.stdout, "");
          writeFileSync(path, before);
        }
        assert.equal(calls.length, 1);
        assert.deepEqual(host.storage, []);
        return;
      }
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
        assert.match(node("setup-check")!.text!, / --expected-accounts=1$/);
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
          const prepare = node("setup-prepare")!.text!;
          for (const variable of [
            "SMB_PROFILE",
            "HAPPY_APP_DATA",
            "HAPPY_HTTPS_LISTEN",
          ]) {
            assert.ok(prepare.includes(variable), locale + ": " + variable);
          }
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
            command +
              ' smb-profile-check --require-dedicated-account-transports --profile="$SMB_PROFILE" --data="$HAPPY_APP_DATA" --management-listen="$HAPPY_HTTPS_LISTEN"' +
              " --expected-accounts=" +
              expected,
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
      command +
        " smb-profile-check --require-dedicated-account-transports --profile=" +
        selected +
        ' --data="$HAPPY_APP_DATA" --management-listen="$HAPPY_HTTPS_LISTEN"' +
        (editing
          ? ' --original-profile="$SMB_PROFILE" --original-sha256="$REVIEWED_SHA256" --candidate-sha256="$CANDIDATE_SHA256"'
          : " --expected-accounts=1"),
    );
    assert.ok(!node("dedicated") && !node("retire"));
    assert.equal(node("setup-sum")?.text, "sha256sum -- " + selected);
    if (!editing)
      assert.ok(!node("setup-receipt") && !node("setup-offline-pin"));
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

for (const scenario of [
  "match",
  "expiry",
  "normal-read",
  "denied",
  "wrong-share",
  "missing-read",
  "writable-primary",
  "unsigned",
  "loopback-encryption",
  "wrong-port",
  "shared",
  "stopped",
  "disabled",
  "workspace",
  "extra",
  "private",
  "unknown",
  "stale",
  "changed-owner",
  "changed-session",
  "edited",
  "hidden",
  "origin",
  "insecure",
  "invalid",
]) {
  test(
    "Check the reported SMB listener against the first-install template: " +
      scenario,
    async (t) => {
      const session = "1".repeat(64),
        owner = "2".repeat(64);
      const location = {
        origin:
          scenario === "insecure"
            ? "http://management.test"
            : "https://management.test",
      };
      let elapsed = 0;
      let expiry: (() => void) | undefined;
      const host = harness(
        async () => {
          throw Error("unexpected request");
        },
        undefined,
        {
          globals: {
            setTimeout(callback: () => void) {
              expiry = callback;
              return 1;
            },
            clearTimeout() {
              expiry = undefined;
            },
            Date: class extends Date {
              static now() {
                return Date.now() + elapsed;
              }
            },
            window: {
              location,
              addEventListener() {},
              removeEventListener() {},
            },
          },
        },
      );
      const mounted = host.mount("SMBNativePanel.vue", {
        active: true,
        owner,
        session,
        locale: "en",
      });
      const before = globalThis.fetch;
      setExpectedSession(session);
      const calls: string[] = [];
      const held = Promise.withResolvers<void>();
      t.after(() => {
        held.resolve();
        mounted.app.unmount();
        setExpectedSession("");
        globalThis.fetch = before;
      });
      globalThis.fetch = async (url, init) => {
        calls.push(init?.method + " " + url);
        const headers = new Headers(init?.headers);
        assert.equal(headers.get("X-Happy-Owner"), owner);
        assert.equal(headers.get("X-Happy-Session"), session);
        assert.equal(init?.body, undefined);
        await held.promise;
        if (scenario === "denied" && calls.length === 2)
          return new Response(null, { status: 403 });
        const body = JSON.stringify(
          scenario === "disabled"
            ? {
                enabled: false,
                listening: false,
                readOnly: false,
                signingRequired: false,
              }
            : {
                enabled: true,
                listening: scenario !== "stopped",
                readOnly:
                  scenario === "missing-read"
                    ? undefined
                    : scenario !== "writable-primary",
                signingRequired: scenario !== "unsigned",
                share: scenario === "wrong-share" ? "other" : "happy",
                address:
                  scenario === "private"
                    ? "192.168.1.5:14445"
                    : scenario === "wrong-port"
                      ? "127.0.0.1:14446"
                      : "127.0.0.1:14445",
                ...(scenario === "shared" || scenario === "stopped"
                  ? {}
                  : { dedicatedAccountTransports: true }),
                ...(scenario === "private" || scenario === "loopback-encryption"
                  ? { encryptionRequired: true }
                  : {}),
                ...(scenario === "workspace"
                  ? { writableWorkspace: "work" }
                  : {}),
                ...(scenario === "extra"
                  ? { additionalShares: ["media"] }
                  : {}),
                ...(scenario === "unknown" ? { other: "unrecognized" } : {}),
              },
        );
        return new Response(body, {
          headers: {
            "Content-Type": "application/json",
            "Content-Length": String(Buffer.byteLength(body)),
          },
        });
      };
      const node = (id: string) =>
        host.nodes().find((n) => n.props["data-testid"] === "native-smb-" + id);
      const enter = async (value: string) => {
        node("verify-port")!.props.onInput({ target: { value } });
        await flush();
      };
      const verify = () => node("verify-read")!.props.onClick();
      const result = () => node("verify-result");
      await flush();
      assert.equal(calls.length, 0);
      if (scenario === "insecure") {
        assert.ok(!node("verify-read"));
        return;
      }
      assert.ok(node("verify-port"));
      await enter("14445");
      const oldVerify = node("verify-read")!.props.onClick;
      if (scenario === "invalid") {
        for (const bad of ["01445", "445", "65536", "14445\n", "14445 "]) {
          await enter(bad);
          await verify();
          assert.equal(calls.length, 0);
        }
        for (const kind of ["onPaste", "onDrop"]) {
          await enter("14445");
          let blocked = false;
          const transfer = { getData: () => "144\n45" };
          node("verify-port")!.props[kind]({
            clipboardData: transfer,
            dataTransfer: transfer,
            preventDefault() {
              blocked = true;
            },
          });
          await flush();
          assert.ok(blocked);
          await verify();
        }
        await enter("14445");
        await oldVerify();
        assert.equal(calls.length, 0);
        return;
      }
      const pending = verify();
      await flush();
      assert.deepEqual(calls, ["GET /api/smb-local/status"]);
      if (scenario === "changed-owner") mounted.props.owner = "4".repeat(64);
      if (scenario === "changed-session")
        mounted.props.session = "5".repeat(64);
      if (scenario === "hidden") host.setVisibility("hidden");
      if (scenario === "origin") location.origin = "https://elsewhere.test";
      if (scenario === "edited") {
        await enter("14446");
        await enter("14445");
      }
      if (scenario === "stale") elapsed = 4000;
      await flush();
      held.resolve();
      await pending;
      await flush();
      assert.deepEqual(host.storage, []);
      if (
        [
          "wrong-share",
          "missing-read",
          "writable-primary",
          "unsigned",
          "loopback-encryption",
        ].includes(scenario)
      ) {
        assert.ok(!result());
        assert.ok(host.nodes().some((n) => n.props.role === "alert" && n.text));
        assert.ok(
          !host.nodes().some((n) => n.text?.includes("127.0.0.1:14445")),
        );
        return;
      }
      if (
        [
          "changed-owner",
          "changed-session",
          "hidden",
          "origin",
          "edited",
          "unknown",
          "stale",
        ].includes(scenario)
      ) {
        assert.ok(!result());
        if (scenario === "origin")
          assert.ok(
            !host.nodes().some((n) => n.text?.includes("127.0.0.1:14445")),
          );
        return;
      }
      assert.ok(result());
      const outcome = ["match", "expiry", "normal-read", "denied"].includes(
        scenario,
      )
        ? "match"
        : scenario === "shared"
          ? "dedicated"
          : ["stopped", "disabled"].includes(scenario)
            ? "offline"
            : ["workspace", "extra"].includes(scenario)
              ? "shares"
              : scenario === "private"
                ? "encrypted"
                : "address";
      assert.equal(result()!.props["data-outcome"], outcome);
      if (scenario === "expiry") {
        assert.ok(expiry);
        elapsed = 3001;
        expiry();
        await flush();
        assert.ok(!result());
        assert.equal(calls.length, 1);
      }
      if (scenario === "normal-read" || scenario === "denied") {
        if (scenario === "normal-read") await node("read")!.props.onClick();
        else await verify();
        await flush();
        assert.ok(!result());
        assert.deepEqual(calls, Array(2).fill("GET /api/smb-local/status"));
      }
      if (scenario === "match") {
        for (const locale of [
          "zh-Hans",
          "zh-Hant",
          "lzh-Hant",
          "en",
          "fr",
          "eo",
        ]) {
          mounted.props.locale = locale;
          await flush();
          assert.ok(result()!.text?.includes("127.0.0.1:14445"));
          assert.ok(node("verify-limit")!.text);
        }
        await enter("14446");
        assert.ok(!result());
        assert.deepEqual(calls, ["GET /api/smb-local/status"]);
      }
    },
  );
}
