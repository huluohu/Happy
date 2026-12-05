import { createSSRApp } from "vue";
import { renderToString } from "@vue/server-renderer";
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";
import { localeKeys } from "../src/locales.ts";
test("native text review shows exact before/after once each with body-free generic JSON", async () => {
  const before = {
    version: "constant-v1",
    status: 200,
    body: "before\n<script>&",
  };
  const after = { version: "constant-v1", status: 503, body: "after\n{PATH}" };
  const h = harness(async () => ({}), undefined, {
    components: ["./HTTPTextReview.vue"],
  });
  const v = h.mount("ConfigurationReview.vue", {
    plan: {
      id: "fixture",
      version: 3,
      before: {
        name: "text",
        kind: "http",
        httpAction: "text",
        target: "",
        httpText: before,
      },
      after: {
        name: "text",
        kind: "http",
        httpAction: "text",
        target: "",
        httpText: after,
      },
      expires: "2099-01-01T00:00:00Z",
    },
    locale: "en",
    busy: false,
    uncertain: false,
  });
  await flush();
  assert.equal(h.id("review-http-text-before-body").text, before.body);
  assert.equal(h.id("review-http-text-after-body").text, after.body);
  const pres = h.nodes().filter((n) => n.type === "pre");
  assert.equal(pres.filter((n) => n.text === before.body).length, 1);
  assert.ok(
    pres
      .filter((n) => n.text?.startsWith("{"))
      .every((n) => !n.text?.includes('"body":')),
  );
  assert.ok(h.nodes().some((n) => n.type === "details"));
  assert.ok(!h.nodes().some((n) => ["textarea", "script"].includes(n.type)));
  for (const locale of localeKeys) {
    v.props.locale = locale;
    await flush();
    assert.ok(h.nodes().some((n) => n.text === messages[locale].textSchema));
    assert.ok(h.nodes().some((n) => n.text === messages[locale].textRestart));
  }
  v.app.unmount();
});

test("programmatic CR/CRLF replacement never binds a normalizing editable textarea", async () => {
  const h = harness(async () => ({}));
  const v = h.mount("HTTPTextEditor.vue", {
    model: { status: "200", body: "valid\n" },
    locale: "en",
    disabled: false,
    tried: true,
  });
  await flush();
  assert.equal(h.id("http-text-body").value, "valid\n");
  for (const body of ["bad\r", "bad\r\n"]) {
    v.props.model.body = body;
    await flush();
    assert.ok(!h.nodes().some((n) => n.type === "textarea"));
    assert.equal(h.id("http-text-detached-body").text, JSON.stringify(body));
    assert.equal(v.props.model.body, body);
  }
  v.app.unmount();
});

test("text review does not present proxy transfer summaries even when replacing a proxy policy", async () => {
  const h = harness(async () => ({}), undefined, {
    components: ["./HTTPTextReview.vue"],
  });
  const before = {
    name: "text",
    kind: "http",
    target: "127.0.0.1:19090",
    httpTransfer: {
      version: "bounded-v1",
      totalSeconds: 120,
      uploadSeconds: 100,
      responseHeaderSeconds: 15,
    },
  };
  const after = {
    name: "text",
    kind: "http",
    httpAction: "text",
    target: "",
    httpText: { version: "constant-v1", status: 200, body: "" },
  };
  const v = h.mount("ConfigurationReview.vue", {
    plan: {
      id: "fixture",
      version: 3,
      before,
      after,
      expires: "2099-01-01T00:00:00Z",
    },
    locale: "en",
    busy: false,
    uncertain: false,
  });
  await flush();
  assert.ok(!h.nodes().some((n) => n.props.id === "review-transfer-after"));
  v.app.unmount();
});

test("actual Vue text disclosure HTML-escapes content without interpreting markup or literal tokens", async () => {
  const h = harness(async () => ({}));
  const html = await renderToString(
    createSSRApp(h.component("HTTPTextReview.vue"), {
      locale: "en",
      after: {
        version: "constant-v1",
        status: 200,
        body: "<script>& {PATH}\n",
      },
    }),
  );
  assert.ok(html.includes("&lt;script&gt;&amp; {PATH}\n"));
  assert.ok(!html.includes("<script>"));
});

test("malformed bidi and C1 disclosure uses visible escapes without literal directional controls or draft mutation", async () => {
  const h = harness(async () => ({}));
  const v = h.mount("HTTPTextEditor.vue", {
    model: { status: "200", body: "invalid\u061c" },
    locale: "en",
    disabled: false,
    tried: true,
  });
  const forbidden = [
    0x061c,
    0x200e,
    0x200f,
    ...Array.from({ length: 5 }, (_, i) => 0x202a + i),
    ...Array.from({ length: 4 }, (_, i) => 0x2066 + i),
    ...Array.from({ length: 33 }, (_, i) => 0x7f + i),
  ];
  for (const cp of forbidden) {
    const char = String.fromCodePoint(cp),
      body = "left" + char + "right";
    v.props.model.body = body;
    await flush();
    const rendered = h.id("http-text-detached-body").text!;
    assert.ok(
      rendered.includes("\\u" + cp.toString(16).padStart(4, "0")),
      cp.toString(16),
    );
    assert.ok(!rendered.includes(char), cp.toString(16));
    assert.equal(v.props.model.body, body);
    assert.ok(!h.nodes().some((n) => n.type === "textarea"));
  }
  v.app.unmount();
});
