import assert from "node:assert/strict";
import test from "node:test";
import { click, flush, harness } from "./auth-static-harness.ts";

for (const scenario of [
  "expired",
  "expired SNI",
  "expired in queue",
  "renew stage",
  "reuse bound",
  "preview still valid",
  "approval expires",
  "already sent",
  "stop unaffected",
  "expired changed fingerprint",
  "expiry while confirming",
  "existing only",
  "failed refresh",
  "failed refresh with review",
  "failed refresh after send",
  "expired response",
  "expiry while previewing",
  "expired clock back",
] as const) {
  test("site TLS replacement: " + scenario, async (t) => {
    let now = Date.UTC(2091, 11, 9, 12);
    let expire: (() => void) | undefined;
    let queued = false;
    let stages = 0;
    const previews: { materialId?: string; enabled: boolean }[] = [];
    let sent = 0;
    let failRead = false;
    let releaseRead: (() => void) | undefined;
    const listen = "127.0.0.1:18080";
    const fingerprint = "b".repeat(64);
    const rows = [
      { certificate: "public", hosts: ["business.test"], fingerprint },
      {
        certificate: "second",
        hosts: ["second.test"],
        fingerprint: "c".repeat(64),
      },
    ].slice(0, scenario === "expired SNI" ? 2 : 1);
    const bound = {
      listen,
      certificate: "public",
      fingerprint,
      certificates: rows,
      hosts: rows.flatMap((row) => row.hosts),
      materialAvailable: true,
      enabled: true,
      status: "active",
      revision: 7,
    };
    const h = harness(
      async (route, body) => {
        if (route === "http/tls" && failRead) {
          await new Promise<void>((done) => (releaseRead = done));
          throw Error("read failed");
        }
        if (route === "http/tls")
          return {
            mode: "short-term-sealed-memory",
            version: 7,
            canManage: true,
            privateKeyMaxBytes: 4096,
            items: [bound],
          };
        if (route === "http/tls/material") {
          stages++;
          return {
            id: String(stages).repeat(48),
            expires: new Date(
              now + (scenario === "expired response" ? 0 : 120000),
            ).toISOString(),
          };
        }
        if (route === "http/tls/preview") {
          previews.push(body);
          if (scenario === "expiry while previewing") now += 120000;
          return {
            id: "approval",
            actor: "owner",
            version: 7,
            before: null,
            after: { name: "web", listen, enabled: true },
            cancelled: false,
            expires: new Date(now + 120000).toISOString(),
            digest: "d".repeat(64),
            operation: "http.frontend_tls",
            tls: {
              ...bound,
              enabled: body.enabled,
              services: ["web"],
              lock: false,
              previousCertificate: "public",
              previousFingerprint: fingerprint,
              previousMode: "https",
              materialLifetime: "process-only",
            },
          };
        }
        assert.equal(route, "http/tls/execute");
        sent++;
        throw new Error("lost response");
      },
      async (action, current) => {
        if (queued) {
          queued = false;
          now += scenario === "expiry while confirming" ? 60000 : 120000;
        }
        return current?.() === false ? undefined : action();
      },
      {
        globals: {
          TextDecoder,
          Date: class extends Date {
            static now() {
              return now;
            }
          },
          setTimeout(callback: () => void, delay: number) {
            if (delay === 120000) expire = callback;
            return setTimeout(callback, delay);
          },
        },
      },
    );
    const view = h.mount("FrontendTLSView.vue", {
      active: true,
      locale: "en",
      blocked: false,
      recovery: null,
      state: {
        version: 7,
        identityVersion: 1,
        ownerStamp: "owner",
        sessionStamp: "session",
        canManageAccounts: true,
        writeBlocked: false,
        jobs: [],
        services: rows.flatMap((row) => [
          {
            kind: "http",
            name: row.certificate + "Web",
            listen,
            httpHost: row.hosts[0] + ":18080",
            enabled: true,
          },
          {
            kind: "certificate",
            name: row.certificate,
            certificateSHA256:
              scenario === "expired changed fingerprint"
                ? "e".repeat(64)
                : row.fingerprint,
            enabled: true,
          },
        ]),
      },
    });
    t.after(() => view.app.unmount());
    await flush();
    const exists = (id: string) => h.nodes().some((n) => n.props.id === id);
    const stage = async () => {
      Object.assign(h.id("frontend-tls-file"), {
        files: [
          {
            size: 3,
            arrayBuffer: async () => new Uint8Array([65, 66, 67]).buffer,
          },
        ],
      });
      await click(h.id("frontend-tls-stage"));
    };
    const preview = async () => {
      await h
        .nodes()
        .find((n) => n.type === "form")!
        .props.onSubmit({ preventDefault() {} });
      await flush();
    };
    if (
      scenario === "failed refresh" ||
      scenario === "failed refresh with review" ||
      scenario === "failed refresh after send"
    ) {
      const displayedLeaf = () =>
        h
          .nodes()
          .some(
            (n) =>
              n.type === "p" &&
              n.props.class === "technical-wrap" &&
              h
                .nodes()
                .some(
                  (parent) => parent.type === "form" && parent.contains(n),
                ) &&
              n.children.some((child) => child.text?.includes(fingerprint)),
          );
      const sentAlready = scenario === "failed refresh after send";
      const reviewed = scenario !== "failed refresh";
      const approve = () =>
        h
          .id("frontend-tls-review")
          .children.find((n) => n.props.class === "actions")!.children[1]!;
      if (reviewed) await preview();
      if (sentAlready) await click(approve());
      assert.ok(exists("frontend-tls-stop"));
      assert.ok(displayedLeaf());
      failRead = true;
      const pendingRead = click(h.id("frontend-tls-refresh"));
      await flush();
      assert.ok(releaseRead);
      const checkHeld =
        sentAlready && h.id("frontend-tls-check").props.disabled;
      releaseRead();
      await pendingRead;
      await flush();
      assert.ok(exists("frontend-tls-error"));
      if (!reviewed) await preview();
      if (reviewed && !sentAlready && exists("frontend-tls-review"))
        await click(approve());
      assert.equal(sent, sentAlready ? 1 : 0);
      assert.equal(previews.length, reviewed ? 1 : 0);
      assert.equal(exists("frontend-tls-review"), sentAlready);
      assert.equal(exists("frontend-tls-check"), sentAlready);
      assert.ok(!exists("frontend-tls-stop"));
      assert.ok(!displayedLeaf());
      if (sentAlready) {
        assert.equal(checkHeld, true);
        assert.equal(h.id("frontend-tls-check").props.disabled, false);
      }
      failRead = false;
      await click(h.id("frontend-tls-refresh"));
      assert.ok(displayedLeaf());
      assert.ok(exists("frontend-tls-stop"));
      assert.equal(exists("frontend-tls-check"), sentAlready);
      if (!sentAlready) {
        await preview();
        assert.ok(exists("frontend-tls-review"));
      }
      assert.equal(sent, sentAlready ? 1 : 0);
      return;
    }
    if (scenario === "existing only") {
      await preview();
      assert.equal(previews.length, 1);
      assert.equal(previews[0].materialId, undefined);
      assert.ok(exists("frontend-tls-review"));
      return;
    }
    await stage();
    assert.equal(stages, 1);
    if (
      scenario === "approval expires" ||
      scenario === "already sent" ||
      scenario === "expiry while confirming"
    ) {
      now += 60000;
      await preview();
      assert.ok(exists("frontend-tls-review"));
      if (scenario !== "approval expires") {
        queued = scenario === "expiry while confirming";
        const buttons = h
          .id("frontend-tls-review")
          .children.find((n) => n.props.class === "actions")!;
        await click(buttons.children[1]);
        assert.equal(sent, scenario === "expiry while confirming" ? 0 : 1);
      }
      now += 60000;
      expire?.();
      await flush();
      assert.equal(exists("frontend-tls-review"), scenario === "already sent");
      assert.equal(exists("frontend-tls-check"), scenario === "already sent");
      return;
    }
    if (scenario === "expiry while previewing") {
      await preview();
      assert.equal(previews.length, 1);
      assert.equal(exists("frontend-tls-review"), false);
      assert.ok(exists("frontend-tls-expired"));
      return;
    }
    if (scenario === "expired in queue") queued = true;
    else if (scenario === "expired response")
      assert.ok(exists("frontend-tls-expired"));
    else if (scenario === "preview still valid") now += 119999;
    else {
      now += 120000;
      expire?.();
      await flush();
    }
    if (scenario === "stop unaffected") {
      await click(h.id("frontend-tls-stop"));
      assert.equal(previews[0].enabled, false);
      return;
    }
    if (scenario === "expired clock back") now -= 60000;
    if (scenario === "expired changed fingerprint")
      assert.equal(exists("frontend-tls-reuse"), false);
    if (scenario === "reuse bound") await click(h.id("frontend-tls-reuse"));
    if (scenario === "renew stage") await stage();
    await preview();
    if (scenario.startsWith("expired")) {
      assert.equal(previews.length, 0);
      assert.ok(exists("frontend-tls-expired"));
    } else {
      assert.equal(previews.length, 1);
      assert.equal(
        previews[0].materialId,
        scenario === "reuse bound" ? undefined : String(stages).repeat(48),
      );
      assert.ok(exists("frontend-tls-review"));
    }
    assert.equal(sent, 0);
  });
}
