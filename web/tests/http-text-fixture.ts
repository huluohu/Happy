/* eslint-disable @typescript-eslint/no-explicit-any -- Synthetic API boundary and host renderer. */
import assert from "node:assert/strict";
import { harness, flush } from "./auth-static-harness.ts";
export const text = (body = "fixture\n<safe>& {PATH}", status = 200) => ({
  version: "constant-v1",
  status,
  body,
});
export const service = () => ({
  name: "text",
  kind: "http",
  httpAction: "text",
  listen: "127.0.0.1:18080",
  target: "",
  enabled: false,
  httpText: text(),
});
export function setup(
  override?: (path: string, body: any) => Promise<any> | undefined,
) {
  const current: any = {
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    schema: 20,
    fileBrowser: { available: true, initialized: false, blocked: false },
    version: 3,
    appliedVersion: 3,
    identityVersion: 2,
    canWrite: true,
    canManageAccounts: true,
    canConfigurePrivateNetwork: true,
    canConfigureBackendDNS: true,
    writeBlocked: false,
    services: [service()],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: {},
  };
  const calls: { path: string; body: any }[] = [];
  let reviewed: any;
  const h = harness(
    async (path, body) => {
      calls.push({ path, body: structuredClone(body) });
      const custom = override?.(path, body);
      if (custom !== undefined) return custom;
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return structuredClone(current);
      if (path === "preview")
        return (reviewed = {
          id: "original",
          actor: "owner",
          version: 3,
          before: structuredClone(
            current.services.find((s: any) => s.name === body.name) ?? null,
          ),
          after: structuredClone(body),
          digest: "d".repeat(64),
          expires: "2099-01-01T00:00:00Z",
          cancelled: false,
        });
      if (path === "execute")
        return {
          id: "original-job",
          planId: reviewed.id,
          service: "text",
          digest: reviewed.digest,
          version: 4,
          status: "succeeded",
          at: "2026-11-07T12:00:00Z",
        };
      return {};
    },
    undefined,
    { components: ["./HTTPTextEditor.vue", "./HTTPTextReview.vue"] },
  );
  const v = h.mount("App.vue");
  // Enter the actual task route through App's navigation event, not hidden Overview fields.
  h.id("nav-web").props.onClick({ preventDefault() {} });
  const button = (text: string) => {
    const n = h
      .nodes()
      .find((n) => n.type === "button" && n.text?.trim() === text);
    assert.ok(n, text);
    return n;
  };
  const submit = async () => {
    const f = h.nodes().find((n) => n.type === "form" && n.props.onSubmit);
    assert.ok(f);
    await f.props.onSubmit({ preventDefault() {} });
    await flush();
  };
  return { h, v, current, calls, button, submit };
}
export const receipt = (status = "unknown") => ({
  id: "original-job",
  planId: "original",
  service: "text",
  digest: "d".repeat(64),
  version: 4,
  status,
  at: "2026-11-07T12:00:00Z",
  ...(status === "unknown" ? { code: "persistence_uncertain" } : {}),
});
