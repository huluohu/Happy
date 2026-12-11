import assert from "node:assert/strict";
import test from "node:test";
import { click, flush, harness } from "./auth-static-harness.ts";
import { BlobArtifact } from "../src/download-artifact.ts";

for (const change of [
  "hold",
  "session",
  "owner",
  "inventory",
  "digest",
] as const) {
  test(`an already prepared public PEM download is revoked on ${change}`, async (t) => {
    const revoked: string[] = [];
    let created = 0;
    let reads = 0;
    let settle: (() => void) | undefined;
    let deferred = false;
    const sha256 = "a".repeat(64);
    let expectedVersion = 3,
      expectedHash = sha256;
    const artifact = {
      content:
        "-----BEGIN CERTIFICATE-----\nLOCAL PUBLIC FIXTURE\n-----END CERTIFICATE-----\n",
      filename: "happy-public-cert-v3-aaaaaaaaaaaa.pem",
    };
    const h = harness(
      async () => {
        throw Error("unexpected ordinary API");
      },
      undefined,
      {
        imports: {
          "./download-artifact": {
            BlobArtifact: class extends BlobArtifact {
              constructor() {
                super({
                  createObjectURL: () => "blob:owned-" + ++created,
                  revokeObjectURL: (url) => revoked.push(url),
                });
              }
            },
          },
        },
        api: {
          async exportCertificate(name: string, version: number, hash: string) {
            assert.deepEqual(
              [name, version, hash],
              ["edge", expectedVersion, expectedHash],
            );
            reads++;
            if (deferred)
              await new Promise<void>((resolve) => {
                settle = resolve;
              });
            return artifact;
          },
        },
      },
    );
    const original = {
      version: 3,
      identityVersion: 12,
      sessionStamp: "session-a",
      ownerStamp: "owner-a",
      jobs: [],
      snapshots: [],
      services: [
        {
          name: "edge",
          kind: "certificate",
          enabled: true,
          certificateSHA256: sha256,
        },
      ],
    };
    const view = h.mount("CertificateView.vue", {
      state: original,
      locale: "en",
      active: true,
      blocked: false,
    });
    t.after(() => view.app.unmount());
    const link = () =>
      h.nodes().find((n) => n.type === "a" && n.props.download);
    const prepare = () =>
      click(
        h
          .id("certificate-inventory")
          .children.flatMap(function buttons(n): (typeof n)[] {
            return n.type === "button" ? [n] : n.children.flatMap(buttons);
          })[0]!,
      );
    const retire = (second: boolean) => {
      if (change === "hold") view.props.blocked = true;
      if (change === "inventory") {
        expectedVersion++;
        view.props.state = { ...view.props.state, version: expectedVersion };
      }
      if (change === "digest") {
        expectedHash = (second ? "c" : "b").repeat(64);
        view.props.state.services[0].certificateSHA256 = expectedHash;
      }
      if (change === "session")
        view.props.state = {
          ...view.props.state,
          sessionStamp: second ? "session-c" : "session-b",
        };
      if (change === "owner")
        view.props.state = {
          ...view.props.state,
          ownerStamp: second ? "owner-c" : "owner-b",
        };
    };
    const resume = async () => {
      view.props.blocked = false;
      await flush();
    };
    await flush();
    await prepare();
    assert.equal(link()?.props.href, "blob:owned-1");
    view.props.state = { ...view.props.state, jobs: [] };
    await flush();
    assert.equal(
      link()?.props.href,
      "blob:owned-1",
      "equivalent inventory refresh must retain the valid exact artifact",
    );
    assert.deepEqual(revoked, []);
    retire(false);
    await flush();
    assert.equal(
      Boolean(link()),
      false,
      "retired download link remained visible",
    );
    assert.deepEqual(revoked, ["blob:owned-1"]);
    await resume();

    deferred = true;
    const old = prepare();
    await flush();
    assert.ok(settle, "original export response should be delayed");
    retire(true);
    await flush();
    settle();
    await old;
    assert.equal(
      Boolean(link()),
      false,
      "retired download link remained visible",
    );
    assert.equal(created, 1, "retired response minted a replacement Blob");
    await resume();

    deferred = false;
    await prepare();
    assert.equal(link()?.props.href, "blob:owned-2");
    assert.equal(reads, 3);
  });
}
