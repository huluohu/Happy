import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "./captured-wire.ts";
import { harness, flush, click, set } from "./auth-static-harness.ts";
const fixture = JSON.parse(
  readFileSync(
    new URL(
      "./fixtures/cloudflare-public-execution-core.json",
      import.meta.url,
    ),
    "utf8",
  ),
);
test("provider panel requires explicit consent and does not collect a token", async (t) => {
  const h = harness(async () => {});
  let calls = 0;
  const context = {
    session: "a".repeat(64),
    owner: "b".repeat(64),
    identityVersion: 1,
    configVersion: 1,
  };
  const m = h.mount("CloudflareOperation.vue", {
    active: true,
    locale: "en",
    services: fixture.state.services,
    context,
    current: () => context,
    liveActive: () => true,
    blocked: false,
    request: async () => {
      calls++;
      return {
        available: false,
        provider: "cloudflare-v1",
        credentials: [],
        maxConcurrent: 2,
      };
    },
    cancelReview: async () => {},
  });
  t.after(() => m.app.unmount());
  await flush();
  await click(h.id("cf-operation-load"));
  assert.equal(calls, 1);
  assert.equal(h.id("cf-operation-preview").props.disabled, true);
  assert.equal(
    h.nodes().some((n) => n.props.type === "password"),
    false,
  );
});

for (const outcome of ["succeeded", "unknown", "config-changed"]) {
  test(
    "unknown tuple survives component remount in owner RAM without another execute: " +
      outcome,
    (t) => recoverAndObserve(t, outcome),
  );
}

test("same-page receipt rejects another hostname and clears the dispatch error only on verified success", (t) =>
  recoverAndObserve(t, "same-page"));

async function recoverAndObserve(
  t: import("node:test").TestContext,
  outcome: string,
) {
  t.mock.method(Date, "now", () => Date.parse(fixture.review.observedAt));
  const context = {
    session: "a".repeat(64),
    owner: "b".repeat(64),
    identityVersion: fixture.review.identityVersion,
    configVersion: fixture.review.version,
  };
  const recovery: Record<string, unknown> = {};
  let executions = 0,
    receipts = 0,
    reads = 0;
  let respond!: (v: unknown) => void;
  const unknown = {
    ...fixture.receipt,
    status: "unknown",
    code: "ddns_provider_unknown",
  };
  const observation = {
    jobId: unknown.id,
    operationStatus: "unknown",
    historicalOutcome: "unknown",
    observedAt: unknown.at,
    content: fixture.review.after,
    matchesTarget: true,
  };
  const h = harness(async () => {});
  const props = {
    active: true,
    locale: "en",
    services: fixture.state.services,
    context,
    current: () => context,
    liveActive: () => true,
    blocked: false,
    recovery,
    onRetain: (v: { owner: string; flow: unknown }) => {
      recovery[v.owner] = v.flow;
    },
    request: async (
      action: string,
      _body: unknown,
      _c: unknown,
      _s: unknown,
      dispatch?: () => void,
    ) => {
      if (action === "descriptor")
        return {
          available: true,
          provider: "cloudflare-v1",
          maxConcurrent: 2,
          credentials: [
            {
              ref: fixture.review.credentialRef,
              zoneId: fixture.review.zoneId,
            },
          ],
        };
      if (action === "preview") return fixture.review;
      if (action === "execute") {
        dispatch?.();
        executions++;
        throw Error("lost");
      }
      if (action === "receipt") {
        receipts++;
        if (outcome === "same-page" && receipts === 1)
          return {
            job: {
              ...fixture.receipt,
              cloudflareDNS: {
                ...fixture.receipt.cloudflareDNS,
                recordName: "replacement.example.com",
              },
            },
          };
        return { job: outcome === "unknown" ? unknown : fixture.receipt };
      }
      if (action === "read-current") {
        reads++;
        assert.equal(
          JSON.stringify(_body),
          JSON.stringify({
            jobId: unknown.id,
            readConsent: true,
          }),
        );
        if (reads === 1) return observation;
        if (reads === 2) throw Error("offline");
        if (reads === 3)
          return {
            ...observation,
            content: fixture.review.before,
            matchesTarget: false,
          };
        if (reads === 4) return { ...observation, jobId: "e".repeat(48) };
        return new Promise((resolve) => {
          respond = resolve;
        });
      }
      throw Error(action);
    },
    cancelReview: async () => {},
  };
  const first = h.mount("CloudflareOperation.vue", props);
  await flush();
  await click(h.id("cf-operation-load"));
  await set(h.id("cf-operation-service"), fixture.review.service);
  await set(h.id("cf-operation-consent"), true);
  await h
    .id("cf-operation-preview")
    .parent!.props.onSubmit({ preventDefault() {} });
  await flush();
  const confirm = h
    .nodes()
    .find((n) => n.type === "button" && n.text === "Confirm one DNS PATCH")!;
  await click(confirm);
  await click(h.id("cf-operation-load"));
  assert.ok(h.id("cf-operation-recover"));
  assert.equal(receipts, 0);
  assert.equal(executions, 1);
  if (outcome === "same-page") {
    t.after(() => first.app.unmount());
    const failed = () => h.nodes().some((n) => n.props.role === "alert");
    assert.ok(failed());
    await click(h.id("cf-operation-recover"));
    assert.ok(failed());
    assert.ok(!h.nodes().some((n) => n.props.id === "cf-operation-finish"));
    const original = () => h.id("cf-operation-original-target").text!;
    assert.ok(original().includes(fixture.review.recordName));
    await click(h.id("cf-operation-recover"));
    assert.ok(h.id("cf-operation-finish"));
    assert.equal(failed(), false);
    assert.ok(original().includes(fixture.review.after));
    assert.equal(receipts, 2);
    assert.equal(executions, 1);
    assert.equal(reads, 0);
    return;
  }
  first.app.unmount();
  if (outcome === "config-changed") {
    context.configVersion++;
    props.services = fixture.state.services.map(
      (s: { cloudflareDNS: object }) => ({
        ...s,
        cloudflareDNS: {
          ...s.cloudflareDNS,
          content: fixture.review.before,
          recordName: "replacement.example.com",
        },
      }),
    );
  }
  const second = h.mount("CloudflareOperation.vue", props);
  t.after(() => second.app.unmount());
  await flush();
  await click(h.id("cf-operation-recover"));
  assert.equal(executions, 1);
  assert.equal(receipts, 1);
  if (outcome !== "unknown") {
    assert.ok(h.id("cf-operation-finish"));
    const target = h.id("cf-operation-original-target").text!;
    assert.ok(target.includes(fixture.review.recordName));
    assert.ok(target.includes(fixture.review.after));
    assert.ok(!target.includes("replacement.example.com"));
    return;
  }
  const read = () => click(h.id("cf-operation-observe"));
  const result = () =>
    h.nodes().find((n) => n.props.id === "cf-operation-observation");
  await read();
  assert.ok(h.nodes().some((n) => n.text?.includes("Observed DNS")));
  const matched = result()?.text;
  await read();
  assert.equal(
    h.nodes().some((n) => n.text?.includes("Observed DNS")),
    false,
  );
  assert.match(matched ?? "", /matches.*unconfirmed/i);
  const target = h.id("cf-operation-original-target").text!;
  for (const part of [
    fixture.review.recordName,
    fixture.review.recordId,
    fixture.review.recordType,
    fixture.review.zoneId,
    fixture.review.after,
  ])
    assert.ok(target.includes(part));
  assert.equal(result(), undefined);
  assert.ok(h.nodes().some((n) => n.props.role === "alert"));
  await read();
  assert.match(result()?.text ?? "", /differs.*unconfirmed/i);
  assert.ok(result()?.text?.includes(fixture.review.before));
  assert.equal(
    h.nodes().some((n) => n.props.role === "alert"),
    false,
  );
  await read();
  assert.equal(result(), undefined);
  const delayed = read();
  await flush();
  second.props.active = false;
  await flush();
  second.props.active = true;
  await flush();
  respond(observation);
  await delayed;
  assert.equal(result(), undefined);
  assert.equal(reads, 5);
  assert.equal(executions, 1);
  assert.equal(receipts, 1);
  assert.equal(h.id("cf-operation-preview").props.disabled, true);
  assert.equal(
    h.nodes().some((n) => n.props.id === "cf-operation-finish"),
    false,
  );
}

test("composition session blocks preview, then owned review cancellation restores focus", async (t) => {
  t.mock.method(Date, "now", () => Date.parse(fixture.review.observedAt));
  const context = {
    session: "a".repeat(64),
    owner: "b".repeat(64),
    identityVersion: fixture.review.identityVersion,
    configVersion: fixture.review.version,
  };
  let previews = 0;
  const h = harness(async () => {}),
    m = h.mount("CloudflareOperation.vue", {
      active: true,
      locale: "en",
      services: fixture.state.services,
      context,
      current: () => context,
      liveActive: () => true,
      blocked: false,
      request: async (action: string) => {
        if (action === "descriptor")
          return {
            available: true,
            provider: "cloudflare-v1",
            maxConcurrent: 2,
            credentials: [
              {
                ref: fixture.review.credentialRef,
                zoneId: fixture.review.zoneId,
              },
            ],
          };
        previews++;
        return fixture.review;
      },
      cancelReview: async () => {},
    });
  t.after(() => m.app.unmount());
  await flush();
  await click(h.id("cf-operation-load"));
  await set(h.id("cf-operation-service"), fixture.review.service);
  await set(h.id("cf-operation-consent"), true);
  const form = h.id("cf-operation-preview").parent!;
  form.props.onCompositionstart();
  await form.props.onSubmit({ preventDefault() {} });
  assert.equal(previews, 0);
  form.props.onCompositionend();
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
  const cancel = h
    .nodes()
    .find((n) => n.type === "button" && n.text === "Cancel this preview")!;
  cancel.focus();
  await click(cancel);
  assert.equal(h.focused, "cf-operation-heading");
});

test("navigation retires composition state before a new explicit preview", async (t) => {
  t.mock.method(Date, "now", () => Date.parse(fixture.review.observedAt));
  const context = {
    session: "a".repeat(64),
    owner: "b".repeat(64),
    identityVersion: fixture.review.identityVersion,
    configVersion: fixture.review.version,
  };
  let previews = 0;
  const h = harness(async () => {}),
    m = h.mount("CloudflareOperation.vue", {
      active: true,
      locale: "en",
      services: fixture.state.services,
      context,
      current: () => context,
      liveActive: () => true,
      blocked: false,
      request: async (action: string) => {
        if (action === "descriptor")
          return {
            available: true,
            provider: "cloudflare-v1",
            maxConcurrent: 2,
            credentials: [
              {
                ref: fixture.review.credentialRef,
                zoneId: fixture.review.zoneId,
              },
            ],
          };
        previews++;
        return fixture.review;
      },
      cancelReview: async () => {},
    });
  t.after(() => m.app.unmount());
  await flush();
  h.id("cf-operation-preview").parent!.props.onCompositionstart();
  m.props.active = false;
  await flush();
  m.props.active = true;
  await flush();
  await click(h.id("cf-operation-load"));
  await set(h.id("cf-operation-service"), fixture.review.service);
  await set(h.id("cf-operation-consent"), true);
  await h
    .id("cf-operation-preview")
    .parent!.props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(previews, 1);
  assert.ok(h.id("cf-operation-review"));
});
test("empty provider form explains enabled config requirement and owns validation", async (t) => {
  const h = harness(async () => {}),
    m = h.mount("CloudflareOperation.vue", {
      active: true,
      locale: "en",
      services: [],
      context: null,
      current: () => null,
      liveActive: () => true,
      blocked: false,
      request: async () => {},
      cancelReview: async () => {},
    });
  t.after(() => m.app.unmount());
  await flush();
  assert.ok(h.id("cf-operation-empty"));
  assert.equal(h.id("cf-operation-preview").parent!.props.novalidate, "");
});

test("fresh panel discovers original unknown only after load and checks without replay", async (t) => {
  const context = {
    session: "a".repeat(64),
    owner: "b".repeat(64),
    identityVersion: fixture.review.identityVersion,
    configVersion: fixture.review.version,
  };
  const id = "a".repeat(48);
  const calls: [string, unknown][] = [];
  const h = harness(async () => {});
  const m = h.mount("CloudflareOperation.vue", {
    active: true,
    locale: "en",
    services: fixture.state.services,
    context,
    current: () => context,
    liveActive: () => true,
    blocked: false,
    request: async (action: string, body: unknown) => {
      calls.push([action, body]);
      if (action === "descriptor")
        return {
          available: true,
          provider: "cloudflare-v1",
          maxConcurrent: 2,
          credentials: [
            {
              ref: fixture.review.credentialRef,
              zoneId: fixture.review.zoneId,
            },
          ],
          recentUnresolved: [
            {
              id,
              service: fixture.review.service,
              recordName: fixture.review.recordName,
              recordType: fixture.review.recordType,
              after: fixture.review.after,
              at: fixture.review.observedAt,
            },
          ],
        };
      if (action === "read-current")
        return {
          jobId: id,
          operationStatus: "unknown",
          historicalOutcome: "unknown",
          observedAt: fixture.review.observedAt,
          content: fixture.review.after,
          matchesTarget: true,
        };
      throw Error(action);
    },
    cancelReview: async () => {},
  });
  t.after(() => m.app.unmount());
  await flush();
  assert.equal(calls.length, 0);
  await click(h.id("cf-operation-load"));
  assert.deepEqual(calls, [["descriptor", undefined]]);
  await click(h.id("cf-operation-history-observe-" + id));
  assert.deepEqual(
    calls.map(([action]) => action),
    ["descriptor", "read-current"],
  );
  assert.equal(
    JSON.stringify(calls[1][1]),
    JSON.stringify({ jobId: id, readConsent: true }),
  );
  const outcome = h.id("cf-operation-history-result-" + id);
  assert.match(outcome?.text ?? "", /historical.*matches.*unconfirmed/i);
  assert.ok(
    h
      .id("cf-operation-history-target-" + id)
      .text?.includes(fixture.review.after),
  );
  assert.ok(h.nodes().every((n) => n.props.id !== "cf-operation-recover"));
});

for (const outcome of [
  "unavailable",
  "unconfirmed",
  "available",
  "navigated",
]) {
  test(
    "descriptor refresh retires the previous unsubmitted review: " + outcome,
    async (t) => {
      t.mock.method(Date, "now", () => Date.parse(fixture.review.observedAt));
      const context = {
        session: "a".repeat(64),
        owner: "b".repeat(64),
        identityVersion: fixture.review.identityVersion,
        configVersion: fixture.review.version,
      };
      const available = {
        available: true,
        provider: "cloudflare-v1",
        maxConcurrent: 2,
        credentials: [
          { ref: fixture.review.credentialRef, zoneId: fixture.review.zoneId },
        ],
      };
      let resume!: () => void;
      const wait = new Promise<void>((resolve) => {
        resume = resolve;
      });
      const actions: string[] = [],
        cancelled: string[] = [];
      const h = harness(async () => {});
      const m = h.mount("CloudflareOperation.vue", {
        active: true,
        locale: "en",
        services: fixture.state.services,
        context,
        current: () => context,
        liveActive: () => true,
        blocked: false,
        request: async (action: string) => {
          actions.push(action);
          if (action === "preview") return fixture.review;
          if (action !== "descriptor") throw Error(action);
          if (actions.length === 1) return available;
          await wait;
          if (outcome === "unconfirmed") throw Error("status unavailable");
          return outcome !== "unavailable"
            ? available
            : { ...available, available: false, credentials: [] };
        },
        cancelReview: async (id: string) => {
          cancelled.push(id);
        },
      });
      t.after(() => m.app.unmount());
      await flush();
      const load = h.id("cf-operation-load");
      await click(load);
      await set(h.id("cf-operation-service"), fixture.review.service);
      await set(h.id("cf-operation-consent"), true);
      const form = h.id("cf-operation-preview").parent!;
      await form.props.onSubmit({ preventDefault() {} });
      await flush();
      assert.ok(h.id("cf-operation-review"));
      const pending = load.props.onClick();
      const duplicate = load.props.onClick();
      await flush();
      const during = h
        .nodes()
        .some((n) => n.props.id === "cf-operation-review");
      if (outcome === "available")
        await form.props.onSubmit({ preventDefault() {} });
      if (outcome === "navigated") {
        m.props.active = false;
        await flush();
        m.props.active = true;
        await flush();
      }
      resume();
      await Promise.all([pending, duplicate]);
      await flush();
      assert.deepEqual(actions, ["descriptor", "preview", "descriptor"]);
      assert.equal(during, false);
      assert.deepEqual(cancelled, [fixture.review.id]);
      assert.equal(
        h.nodes().some((n) => n.text?.includes("Provider unavailable.")),
        outcome === "unavailable",
      );
      assert.equal(
        h
          .nodes()
          .some((n) => n.text?.includes("Request failed or context changed.")),
        outcome === "unconfirmed",
      );
      if (outcome === "navigated")
        await set(h.id("cf-operation-service"), fixture.review.service);
      assert.ok(h.nodes().every((n) => n.props.id !== "cf-operation-review"));
      assert.equal(h.id("cf-operation-preview").props.disabled, true);
      assert.equal(
        (h.id("cf-operation-consent") as { checked?: boolean }).checked,
        false,
      );
      await set(h.id("cf-operation-consent"), true);
      await form.props.onSubmit({ preventDefault() {} });
      await flush();
      assert.deepEqual(
        actions.slice(3),
        outcome === "available" ? ["preview"] : [],
      );
      assert.equal(
        h.nodes().some((n) => n.props.id === "cf-operation-review"),
        outcome === "available",
      );
    },
  );
}

for (const mismatch of ["ref", "zone"]) {
  test(
    "a loaded descriptor explains the selected configuration mismatch: " +
      mismatch,
    async (t) => {
      const context = {
        session: "a".repeat(64),
        owner: "b".repeat(64),
        identityVersion: fixture.review.identityVersion,
        configVersion: fixture.review.version,
      };
      const ref = fixture.review.credentialRef,
        zoneId = fixture.review.zoneId;
      const otherZone = (zoneId[0] === "a" ? "b" : "a").repeat(32);
      const actions: string[] = [];
      const h = harness(async () => {});
      const m = h.mount("CloudflareOperation.vue", {
        active: true,
        locale: "en",
        services: fixture.state.services,
        context,
        current: () => context,
        liveActive: () => true,
        blocked: false,
        request: async (action: string) => {
          actions.push(action);
          if (action !== "descriptor" || actions.length > 1)
            throw Error("no status");
          return {
            available: true,
            provider: "cloudflare-v1",
            maxConcurrent: 2,
            credentials: [
              { ref: "unrelated-reference", zoneId },
              ...(mismatch === "zone" ? [{ ref, zoneId: otherZone }] : []),
            ],
          };
        },
        cancelReview: async () => {},
      });
      t.after(() => m.app.unmount());
      await flush();
      const diagnostic = () =>
        h.nodes().find((n) => n.props.id === "cf-operation-binding")?.text;
      await set(h.id("cf-operation-service"), fixture.review.service);
      assert.equal(diagnostic(), undefined);
      await click(h.id("cf-operation-load"));
      assert.match(
        diagnostic() ?? "",
        mismatch === "zone" ? /Zone ID/ : /Credential reference/,
      );
      const translations = new Set<string>();
      for (const locale of [
        "en",
        "zh-Hans",
        "zh-Hant",
        "lzh-Hant",
        "fr",
        "eo",
      ]) {
        m.props.locale = locale;
        await flush();
        const hint = diagnostic();
        assert.ok(hint);
        assert.ok(
          !hint.includes("unrelated-reference") && !hint.includes(otherZone),
        );
        translations.add(hint);
      }
      assert.equal(translations.size, 6);
      await set(h.id("cf-operation-consent"), true);
      assert.equal(h.id("cf-operation-preview").props.disabled, true);
      await h
        .id("cf-operation-preview")
        .parent!.props.onSubmit({ preventDefault() {} });
      await click(h.id("cf-operation-load"));
      assert.equal(diagnostic(), undefined);
      assert.deepEqual(actions, ["descriptor", "descriptor"]);
    },
  );
}

for (const first of ["answered", "lost"]) {
  test(
    "one explicit Cloudflare GET cannot replace a review or survive " + first,
    async (t) => {
      t.mock.method(Date, "now", () => Date.parse(fixture.review.observedAt));
      const context = {
        session: "a".repeat(64),
        owner: "b".repeat(64),
        identityVersion: fixture.review.identityVersion,
        configVersion: fixture.review.version,
      };
      const calls: string[] = [];
      const h = harness(async () => {});
      const m = h.mount("CloudflareOperation.vue", {
        active: true,
        locale: "en",
        services: fixture.state.services,
        context,
        current: () => context,
        liveActive: () => true,
        blocked: false,
        request: async (
          action: string,
          body:
            | { confirm?: string; readConsent?: boolean; name?: string }
            | undefined,
          _c: unknown,
          _signal: unknown,
          dispatch?: () => void,
        ) => {
          if (action === "descriptor")
            return {
              available: true,
              provider: "cloudflare-v1",
              maxConcurrent: 2,
              credentials: [
                {
                  ref: fixture.review.credentialRef,
                  zoneId: fixture.review.zoneId,
                },
              ],
            };
          if (action === "preview") {
            calls.push(
              body?.readConsent && body.name === fixture.review.service
                ? "read"
                : "bad",
            );
            if (first === "lost" && calls.length === 1) throw Error("no reply");
            return fixture.review;
          }
          if (action === "execute") {
            dispatch?.();
            calls.push(body?.confirm === fixture.review.id ? "patch" : "bad");
            return { job: fixture.receipt };
          }
          throw Error(action);
        },
        cancelReview: async () => {
          calls.push("cancel");
        },
      });
      t.after(() => m.app.unmount());
      await flush();
      await click(h.id("cf-operation-load"));
      await set(h.id("cf-operation-service"), fixture.review.service);
      const consent = h.id("cf-operation-consent");
      const preview = h.id("cf-operation-preview");
      const submit = () =>
        preview.parent!.props.onSubmit({ preventDefault() {} });
      await set(consent, true);
      await submit();
      await flush();
      await submit();
      await flush();
      assert.deepEqual(calls, ["read"]);
      assert.equal(preview.props.disabled, true);
      assert.equal((consent as { checked?: boolean }).checked, false);
      if (first === "lost") {
        assert.equal(consent.props.disabled, false);
        await set(consent, true);
        await submit();
        await flush();
      }
      const expected = first === "lost" ? ["read", "read"] : ["read"];
      assert.deepEqual(calls, expected);
      assert.ok(h.id("cf-operation-review"));
      assert.equal(consent.props.disabled, true);
      const confirm = h
        .nodes()
        .find(
          (n) => n.type === "button" && n.text === "Confirm one DNS PATCH",
        )!;
      await click(confirm);
      assert.deepEqual(calls, [...expected, "patch"]);
      await click(h.id("cf-operation-finish"));
      await submit();
      assert.deepEqual(calls, [...expected, "patch"]);
      assert.equal(preview.props.disabled, true);
    },
  );
}

for (const stage of [
  "confirmation",
  "queued dispatch",
  "lost after send",
  "on time",
]) {
  test("manual DNS review deadline at " + stage, async (t) => {
    let now = Date.parse(fixture.review.observedAt);
    const late = Date.parse(fixture.review.expires) + 1;
    t.mock.method(Date, "now", () => now);
    const context = {
      session: "a".repeat(64),
      owner: "b".repeat(64),
      identityVersion: fixture.review.identityVersion,
      configVersion: fixture.review.version,
    };
    const h = harness(async () => {});
    let reads = 0,
      sends = 0,
      cancels = 0;
    const m = h.mount("CloudflareOperation.vue", {
      active: true,
      locale: "en",
      services: fixture.state.services,
      context,
      current: () => context,
      liveActive: () => true,
      blocked: false,
      request: async (
        action: string,
        _body: unknown,
        _context: unknown,
        _signal: unknown,
        dispatch?: () => void,
      ) => {
        if (action === "descriptor")
          return {
            available: true,
            provider: "cloudflare-v1",
            maxConcurrent: 2,
            credentials: [
              {
                ref: fixture.review.credentialRef,
                zoneId: fixture.review.zoneId,
              },
            ],
          };
        if (action === "preview") {
          reads++;
          return fixture.review;
        }
        if (action === "execute") {
          if (stage === "queued dispatch") now = late;
          dispatch!();
          sends++;
          if (stage === "on time") return { job: fixture.receipt };
          now = late;
          throw Error("lost");
        }
        throw Error(action);
      },
      cancelReview: async () => {
        cancels++;
      },
    });
    t.after(() => m.app.unmount());
    await flush();
    await click(h.id("cf-operation-load"));
    await set(h.id("cf-operation-service"), fixture.review.service);
    await set(h.id("cf-operation-consent"), true);
    await h
      .id("cf-operation-preview")
      .parent!.props.onSubmit({ preventDefault() {} });
    await flush();
    const confirm = h
      .nodes()
      .find((n) => n.type === "button" && n.text === "Confirm one DNS PATCH")!;
    if (stage === "confirmation") now = late;
    if (stage === "on time") now = late - 2;
    await click(confirm);
    if (stage === "on time") {
      assert.equal(sends, 1);
      assert.ok(h.id("cf-operation-finish"));
      assert.equal(cancels, 0);
      return;
    }
    assert.equal(sends, stage === "lost after send" ? 1 : 0);
    assert.equal(reads, 1);
    assert.equal(cancels, 0);
    assert.ok(!h.nodes().some((n) => n.props.id === "cf-operation-review"));
    assert.ok(h.nodes().some((n) => n.props.role === "alert"));
    assert.equal(h.id("cf-operation-preview").props.disabled, true);
    if (stage === "lost after send") {
      assert.ok(h.id("cf-operation-recover"));
      assert.equal(h.id("cf-operation-consent").props.disabled, true);
    } else {
      assert.ok(!h.nodes().some((n) => n.props.id === "cf-operation-recover"));
      await set(h.id("cf-operation-consent"), true);
      assert.equal(h.id("cf-operation-preview").props.disabled, false);
      assert.equal(reads, 1);
    }
  });
}
