import test from "node:test";
import assert from "node:assert/strict";
import { click, set, flush } from "./auth-static-harness.ts";
import { setup, receipt, text } from "./http-text-fixture.ts";
import { messages } from "../src/locales.ts";
import { locales, themes } from "../src/preferences.ts";
const m = messages["zh-Hans"];
const absent = (x: ReturnType<typeof setup>, id: string) =>
  !x.h.nodes().some((n) => n.props.id === id);
test("mounted text flow selects native editor, focuses invalid bytes, invalidates review and executes only explicit matching receipt", async () => {
  const x = setup();
  await flush();
  await click(x.button(m.edit));
  assert.equal(x.h.id("http-action").value, "text");
  for (const id of [
    "target",
    "backend-dns-enabled",
    "pool-enabled",
    "cors-enabled",
    "http-transfer-enabled",
    "upstream-scheme",
    "http-preserve-host",
  ])
    assert.ok(absent(x, id), id);
  await set(x.h.id("http-text-body"), "a".repeat(8193));
  await x.submit();
  assert.equal(x.h.focused, "http-text-body");
  assert.equal(x.h.id("http-text-body").props["aria-invalid"], true);
  assert.ok(!x.calls.some((c) => c.path === "preview"));
  const exact = "line\n<script> & ${TOKEN}\n";
  await set(x.h.id("http-text-body"), exact);
  await set(x.h.id("http-text-status"), "503");
  const form = x.h.nodes().find((n) => n.type === "form" && n.props.onSubmit)!;
  await form.props.onSubmit({ preventDefault() {}, isComposing: true });
  assert.ok(!x.calls.some((c) => c.path === "preview"));
  form.props.onCompositionstart();
  await x.submit();
  assert.ok(!x.calls.some((c) => c.path === "preview"));
  form.props.onCompositionend();
  await Promise.all([x.submit(), x.submit()]);
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  assert.deepEqual(
    x.calls.find((c) => c.path === "preview")!.body.httpText,
    text(exact, 503),
  );
  assert.equal(x.h.id("review-http-text-after-body").text, exact);
  assert.ok(absent(x, "review-transfer-after"));
  await set(x.h.id("http-text-status"), "504");
  assert.ok(
    !x.h.nodes().some((n) => n.type === "button" && n.text === m.execute),
  );
  await x.submit();
  const cancel = x.button(m.cancel);
  cancel.focus();
  await click(cancel);
  assert.equal(x.h.focused, "root-preview");
  await x.submit();
  const apply = x.button(m.execute);
  await Promise.all([click(apply), click(apply)]);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  assert.ok(!JSON.stringify(x.h.storage).includes(exact));
  x.v.app.unmount();
});
test("hidden malformed backend/CORS/transfer fields cannot lock or steal focus from text", async () => {
  const x = setup();
  Object.assign(x.current.services[0], {
    target: "bad",
    backendDNS: { resolver: "bad", family: "bad", addresses: [] },
    backendPool: { mode: "bad", targets: [] },
    httpTransfer: {
      version: "bounded-v1",
      totalSeconds: 0,
      uploadSeconds: 0,
      responseHeaderSeconds: 0,
    },
    httpCORS: { origins: ["bad"], methods: [], requestHeaders: [] },
    webSocket: true,
    webSocketMaxSeconds: 0,
    httpStripPrefix: true,
  });
  x.current.canConfigureBackendDNS = false;
  await flush();
  await click(x.button(m.edit));
  await x.submit();
  x.button(m.execute);
  const p = x.calls.find((c) => c.path === "preview")!.body;
  for (const k of [
    "backendDNS",
    "backendPool",
    "httpTransfer",
    "httpCORS",
    "upstreamScheme",
  ])
    assert.equal(p[k], undefined, k);
  assert.equal(p.target, "");
  x.v.app.unmount();
});
test("loaded CR and CRLF stay detached and read-only until explicitly replaced, never normalized", async () => {
  for (const body of ["one\rtwo", "one\r\ntwo"]) {
    const x = setup();
    x.current.services[0].httpText = text(body);
    await flush();
    await click(x.button(m.edit));
    assert.ok(absent(x, "http-text-body"));
    assert.equal(x.h.id("http-text-detached-body").text, JSON.stringify(body));
    await x.submit();
    assert.ok(!x.calls.some((c) => c.path === "preview"));
    await click(x.h.id("http-text-replace"));
    assert.equal(x.h.id("http-text-body").value, "");
    await x.submit();
    assert.equal(
      x.calls.find((c) => c.path === "preview")!.body.httpText.body,
      "",
    );
    x.v.app.unmount();
  }
});
test("all 24 locale/theme pairs preserve exact LF content, escaped disclosure and warnings without requests", async () => {
  const x = setup();
  const exact = "字\n<script>& {PATH}\n";
  x.current.services[0].httpText = text(exact);
  await flush();
  await click(x.button(m.edit));
  await set(x.h.id("http-text-status"), "404");
  for (const locale of locales)
    for (const theme of themes) {
      await set(x.h.id("top-locale"), locale);
      await set(x.h.id("top-theme"), theme);
      assert.equal(x.h.id("http-text-body").value, exact);
      assert.equal(x.h.id("http-text-status").value, "404");
      assert.ok(x.h.nodes().some((n) => n.text === messages[locale].textHelp));
      assert.ok(
        x.h.nodes().some((n) => n.text === messages[locale].textPrivacy),
      );
    }
  assert.ok(!x.calls.some((c) => ["preview", "execute"].includes(c.path)));
  await x.submit();
  assert.equal(
    x.calls.find((c) => c.path === "preview")!.body.httpText.body,
    exact,
  );
  const requestCount = x.calls.length;
  for (const locale of locales)
    for (const theme of themes) {
      await set(x.h.id("top-locale"), locale);
      await set(x.h.id("top-theme"), theme);
      assert.equal(x.h.id("review-http-text-after-body").text, exact);
      for (const key of [
        "textHelp",
        "textPrivacy",
        "textSchema",
        "textRestart",
      ] as const)
        assert.ok(x.h.nodes().some((n) => n.text === messages[locale][key]));
      assert.equal(x.h.id("http-text-body").value, exact);
    }
  assert.equal(x.calls.length, requestCount);
  assert.ok(!x.h.nodes().some((n) => n.type === "script"));
  assert.ok(!JSON.stringify(x.h.storage).includes(exact));
  x.v.app.unmount();
});
test("same-service action switches retain local body but new/load/copy/authority resets replace it", async () => {
  const x = setup();
  await flush();
  await click(x.button(m.edit));
  await set(x.h.id("http-text-body"), "unsaved fixture");
  await set(x.h.id("http-action"), "proxy");
  await set(x.h.id("target"), "127.0.0.1:19090");
  await x.submit();
  assert.equal(
    x.calls.find((c) => c.path === "preview")!.body.httpText,
    undefined,
  );
  await click(x.button(m.cancel));
  await set(x.h.id("http-action"), "text");
  assert.equal(x.h.id("http-text-body").value, "unsaved fixture");
  await click(x.button(m.serviceCopy));
  assert.equal(x.h.id("http-text-body").value, "unsaved fixture");
  await click(x.h.id("service-draft-discard"));
  assert.equal(x.h.id("http-text-body").value, text().body);
  assert.equal(x.h.id("name").value, "");
  await click(x.button(m.serviceNew));
  await click(x.h.id("service-draft-discard"));
  await set(x.h.id("protocol"), "http");
  await set(x.h.id("http-action"), "text");
  assert.equal(x.h.id("http-text-body").value, "");
  await click(x.button(m.edit));
  await click(x.h.id("service-draft-discard"));
  assert.equal(x.h.id("http-text-body").value, text().body);
  for (const change of ["session", "owner"]) {
    await set(x.h.id("http-text-body"), "must disappear");
    x.current.sessionStamp = (change === "session" ? "c" : "d").repeat(64);
    if (change === "owner") x.current.ownerStamp = "e".repeat(64);
    await click(x.button(m.refresh));
    await set(x.h.id("protocol"), "http");
    await set(x.h.id("http-action"), "text");
    assert.equal(x.h.id("http-text-body").value, "");
  }
  await set(x.h.id("http-text-body"), "logout fixture");
  await click(x.h.id("account-signout"));
  await set(x.h.id("login-username"), "fixture-owner");
  await set(x.h.id("login-password"), "fixture password");
  await x.submit();
  await set(x.h.id("protocol"), "http");
  await set(x.h.id("http-action"), "text");
  assert.equal(x.h.id("http-text-body").value, "");
  x.v.app.unmount();
});
test("lost Execute plus failed state read releases busy but only original matching final receipt releases unknown", async () => {
  let lose = false;
  const x = setup((path) =>
    path === "execute"
      ? ((lose = true), Promise.reject(Error("synthetic timeout")))
      : path === "state" && lose
        ? Promise.reject(Error("synthetic read timeout"))
        : undefined,
  );
  await flush();
  await click(x.button(m.edit));
  await x.submit();
  await click(x.button(m.execute));
  assert.equal(x.button(m.refresh).props.disabled, false);
  await x.submit();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  lose = false;
  x.current.jobs = [{ ...receipt("succeeded"), digest: "0".repeat(64) }];
  await click(x.button(m.refresh));
  await x.submit();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  x.current.jobs = [receipt("succeeded")];
  await click(x.button(m.refresh));
  await x.submit();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 2);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  assert.ok(!JSON.stringify(x.h.storage).includes(text().body));
  x.v.app.unmount();
});

test("invalid status and missing loaded policy stay visible and blocked before any preview", async () => {
  for (const httpText of [text("", 201), undefined]) {
    const x = setup();
    x.current.services[0].httpText = httpText;
    await flush();
    await click(x.button(m.edit));
    await x.submit();
    assert.equal(x.h.focused, "http-text-status");
    assert.equal(x.h.id("http-text-status").props["aria-invalid"], true);
    assert.equal(x.h.id("http-text-status").value, httpText ? "201" : "");
    assert.ok(!x.calls.some((c) => c.path === "preview"));
    x.v.app.unmount();
  }
});

test("text path guidance describes route matching without forwarding or backend target promises", async () => {
  const x = setup();
  await flush();
  await click(x.button(m.edit));
  for (const locale of locales) {
    await set(x.h.id("top-locale"), locale);
    assert.notEqual(
      x.h.id("http-path-help").text,
      messages[locale].proxyPathHelp,
    );
    assert.ok(
      x.h.nodes().some((n) => n.text === messages[locale].responseHeadersHelp),
    );
  }
  x.v.app.unmount();
});

test("late text previews cannot publish after body edit, route, session, owner or unmount", async () => {
  for (const action of ["body", "route", "session", "owner", "unmount"]) {
    let resolve!: (value: unknown) => void;
    let saved: unknown;
    const x = setup((path, body) =>
      path === "preview"
        ? new Promise((r) => {
            resolve = r;
            saved = structuredClone(body);
          })
        : undefined,
    );
    await flush();
    await click(x.button(m.edit));
    const pending = x.submit();
    await flush();
    if (action === "body")
      await set(x.h.id("http-text-body"), "changed during preview");
    if (action === "route") await click(x.h.id("nav-settings"));
    if (action === "session" || action === "owner") {
      x.current.sessionStamp = "f".repeat(64);
      if (action === "owner") x.current.ownerStamp = "e".repeat(64);
      await click(x.button(m.refresh));
    }
    if (action === "unmount") x.v.app.unmount();
    resolve({
      id: "late",
      actor: "owner",
      version: 3,
      digest: "d".repeat(64),
      after: saved,
      cancelled: false,
      expires: "2099-01-01T00:00:00Z",
    });
    await pending;
    await flush();
    if (action === "route") await click(x.h.id("nav-web"));
    assert.ok(
      !x.h.nodes().some((n) => n.type === "button" && n.text === m.execute),
      action,
    );
    assert.ok(!x.calls.some((c) => c.path === "execute"));
    if (action !== "unmount") x.v.app.unmount();
  }
});

test("loaded null or missing body cannot become valid through status-only editing and needs explicit replacement", async () => {
  for (const raw of [null, undefined]) {
    const x = setup();
    x.current.services[0].httpText = {
      version: "constant-v1",
      status: 200,
      ...(raw === undefined ? {} : { body: raw }),
    };
    await flush();
    await click(x.button(m.edit));
    await set(x.h.id("http-text-status"), "404");
    await x.submit();
    assert.equal(x.calls.filter((c) => c.path === "preview").length, 0);
    assert.ok(absent(x, "http-text-body"));
    assert.equal(
      x.h.id("http-text-detached-body").text,
      raw === undefined ? "undefined" : "null",
    );
    for (const locale of locales)
      for (const theme of themes) {
        await set(x.h.id("top-locale"), locale);
        await set(x.h.id("top-theme"), theme);
        assert.ok(absent(x, "http-text-body"));
        assert.equal(
          x.h.id("http-text-detached-body").text,
          raw === undefined ? "undefined" : "null",
        );
      }
    await set(x.h.id("top-locale"), "zh-Hans");
    assert.equal(x.h.focused, "http-text-replace");
    await set(x.h.id("http-text-status"), "503");
    await x.submit();
    assert.equal(x.calls.filter((c) => c.path === "preview").length, 0);
    await click(x.h.id("http-text-replace"));
    assert.equal(x.h.id("http-text-body").value, "");
    assert.equal(x.h.focused, "http-text-body");
    await x.submit();
    assert.deepEqual(
      x.calls.find((c) => c.path === "preview")!.body.httpText,
      text("", 503),
    );
    x.v.app.unmount();
  }
});

test("malformed loaded text remains fenced when copied while new, valid load and logout replace its owner", async () => {
  const x = setup();
  x.current.services[0].httpText = {
    version: "constant-v1",
    status: 200,
    body: null,
  };
  await flush();
  await click(x.button(m.edit));
  await click(x.button(m.serviceCopy));
  await set(x.h.id("name"), "copied-text");
  await set(x.h.id("http-text-status"), "404");
  await x.submit();
  assert.ok(absent(x, "http-text-body"));
  assert.ok(!x.calls.some((c) => c.path === "preview"));
  await click(x.button(m.serviceNew));
  await click(x.h.id("service-draft-discard"));
  await set(x.h.id("protocol"), "http");
  await set(x.h.id("http-action"), "text");
  assert.equal(x.h.id("http-text-body").value, "");
  await set(x.h.id("name"), "new-text");
  await x.submit();
  assert.deepEqual(
    x.calls.find((c) => c.path === "preview")!.body.httpText,
    text("", 200),
  );
  await click(x.button(m.cancel));
  x.current.services[0].httpText = text("loaded\n字\n", 410);
  await click(x.button(m.refresh));
  await click(x.button(m.edit));
  await click(x.h.id("service-draft-discard"));
  assert.equal(x.h.id("http-text-body").value, "loaded\n字\n");
  x.current.services[0].httpText = { version: "constant-v1", status: 200 };
  await click(x.button(m.refresh));
  await click(x.button(m.edit));
  assert.ok(absent(x, "http-text-body"));
  await click(x.h.id("account-signout"));
  await set(x.h.id("login-username"), "fixture-owner");
  await set(x.h.id("login-password"), "fixture password");
  await x.submit();
  await set(x.h.id("protocol"), "http");
  await set(x.h.id("http-action"), "text");
  assert.equal(x.h.id("http-text-body").value, "");
  x.v.app.unmount();
});
