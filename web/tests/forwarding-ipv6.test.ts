import test from "node:test";
import assert from "node:assert/strict";
import {
  loopbackEndpointsValid,
  networkDraft,
  networkValid,
} from "../src/service-network-model.ts";
import { serviceDraft, servicePayload } from "../src/service-payload.ts";
import { messages } from "../src/locales.ts";
import { locales } from "../src/preferences.ts";

test("local forwarding accepts four canonical loopback family combinations without widening private-v1", () => {
  for (const kind of [undefined, "tcp", "udp"] as const) {
    for (const listen of ["127.0.0.1:1024", "[::1]:1024"])
      for (const target of ["127.0.0.1:65535", "[::1]:65535"]) {
        assert.equal(
          loopbackEndpointsValid(kind, listen, target),
          true,
          `${kind} ${listen} ${target}`,
        );
        const draft = serviceDraft({
          name: "v6",
          kind,
          listen,
          target,
          enabled: true,
        });
        const payload = servicePayload(draft);
        assert.equal(payload.listen, listen);
        assert.equal(payload.target, target);
        assert.equal(payload.network, undefined);
        const copy = serviceDraft(payload, "copy");
        assert.equal(copy.listen, listen);
        assert.equal(copy.target, target);
        assert.equal(copy.name, "");
        assert.equal(copy.enabled, false);
      }
    for (const bad of [
      "127.0.0.2:18080",
      "127.1.2.3:18080",
      "[::ffff:127.0.0.1]:18080",
      "[0:0:0:0:0:0:0:1]:18080",
      "[::1%lo]:18080",
      "[fd00::1]:18080",
      "[2001:db8::1]:18080",
      "[::]:18080",
      "localhost:18080",
      "0.0.0.0:18080",
      "[::1]:08080",
      "[::1]:80",
      "[::1]:65536",
      "::1:18080",
    ]) {
      assert.equal(
        loopbackEndpointsValid(kind, bad, "[::1]:19090"),
        false,
        bad,
      );
      assert.equal(
        loopbackEndpointsValid(kind, "127.0.0.1:19090", bad),
        false,
        bad,
      );
    }
    assert.equal(
      loopbackEndpointsValid(kind, "[::1]:18080", "[::1]:18080"),
      false,
    );
    const network = networkDraft();
    Object.assign(network, {
      enabled: true,
      sources: "127.0.0.1/32",
      target: "127.0.0.1/32",
    });
    assert.equal(
      networkValid(network, kind, "[::1]:18080", "127.0.0.1:19090"),
      false,
    );
    assert.equal(
      networkValid(network, kind, "127.0.0.1:18080", "[::1]:19090"),
      false,
    );
  }
  assert.equal(
    loopbackEndpointsValid("http", "[::1]:18080", "127.0.0.1:19090"),
    false,
  );
  assert.equal(loopbackEndpointsValid("static", "[::1]:18080", ""), false);
  assert.equal(
    loopbackEndpointsValid("http", "127.0.0.1:18080", "[::1]:443"),
    true,
  );
});
test("six locale forwarding help describes exact local scope and shared UDP limit", () => {
  for (const locale of locales) {
    assert.match(messages[locale].tcpLocalHelp, /\[::1\]/);
    assert.match(messages[locale].tcpLocalHelp, /1024–65535/);
    assert.match(messages[locale].udpHelp, /\[::1\]/);
    assert.match(messages[locale].udpHelp, /65[ ,]507/);
    assert.doesNotMatch(messages[locale].localHelp, /\[::1\]/);
  }
});
