import test from "node:test";
import assert from "node:assert/strict";
import { serviceDraft, servicePayload } from "../src/service-payload.ts";
import { serviceConfiguration } from "../src/service-inventory.ts";
const base = {
  name: "tcp",
  listen: "127.0.0.1:18080",
  target: "127.0.0.1:19090",
  enabled: false,
};
test("TCP policy defaults display effectively but payload omits defaults and projects by protocol", () => {
  for (const value of [undefined, 0, 64]) {
    const d = serviceDraft({
      ...base,
      tcpMaxConnections: value,
      tcpIdleSeconds: 0,
    });
    assert.equal(d.tcpMaxConnections, 64);
    assert.equal(d.tcpIdleSeconds, 60);
    assert.equal(servicePayload(d).tcpMaxConnections, undefined);
    assert.equal(servicePayload(d).tcpIdleSeconds, undefined);
  }
  const d = serviceDraft({ ...base, tcpMaxConnections: 2, tcpIdleSeconds: 3 });
  assert.equal(servicePayload(d).tcpMaxConnections, 2);
  assert.equal(servicePayload(d).tcpIdleSeconds, 3);
  const copy = serviceDraft({ ...d, enabled: true }, "copy");
  assert.equal(copy.enabled, false);
  assert.equal(copy.tcpMaxConnections, 2);
  for (const kind of ["udp", "http", "static"] as const) {
    d.kind = kind;
    const p = servicePayload(d);
    assert.equal(p.tcpMaxConnections, undefined);
    assert.equal(p.tcpIdleSeconds, undefined);
    assert.equal(d.tcpMaxConnections, 2);
  }
  assert.equal(
    JSON.parse(
      serviceConfiguration({
        ...base,
        tcpMaxConnections: 2,
        tcpIdleSeconds: 3,
      }),
    ).tcpMaxConnections,
    2,
  );
});

test("raw invalid TCP values are not silently converted to effective defaults", async () => {
  const { tcpResourceField, tcpResourceRequiresStop } = await import(
    "../src/tcp-resource-model.ts"
  );
  for (const bad of [-1, 65, 1.5, NaN, Infinity, "", null, "2"]) {
    const d = serviceDraft({ ...base, tcpMaxConnections: bad } as never);
    assert.equal(tcpResourceField(d), "tcp-max-connections");
  }
  for (const bad of [0, -1, 301, 1.5, NaN, Infinity, "", null, "60"]) {
    const d = serviceDraft(base);
    d.tcpIdleSeconds = bad as number;
    assert.equal(tcpResourceField(d), "tcp-idle-seconds");
  }
  assert.equal(
    tcpResourceRequiresStop(
      { ...base, enabled: true, tcpMaxConnections: 0, tcpIdleSeconds: 0 },
      { ...base, tcpMaxConnections: 64, tcpIdleSeconds: 60 },
    ),
    false,
  );
  assert.equal(
    tcpResourceRequiresStop(
      { ...base, enabled: true },
      { ...base, tcpMaxConnections: 2 },
    ),
    true,
  );
});

test("TCP boundaries and zero wire defaults keep the exact nondefault payload", async () => {
  const { tcpResourceField } = await import("../src/tcp-resource-model.ts");
  for (const [max, idle] of [
    [1, 1],
    [64, 300],
  ]) {
    const draft = serviceDraft({
      ...base,
      tcpMaxConnections: max,
      tcpIdleSeconds: idle,
    });
    assert.equal(tcpResourceField(draft), null);
    assert.equal(servicePayload(draft).tcpIdleSeconds, idle);
  }
  assert.equal(
    servicePayload({ ...base, tcpMaxConnections: 0, tcpIdleSeconds: 0 })
      .tcpMaxConnections,
    undefined,
  );
  assert.equal(
    servicePayload({ ...base, tcpMaxConnections: 0, tcpIdleSeconds: 0 })
      .tcpIdleSeconds,
    undefined,
  );
});
