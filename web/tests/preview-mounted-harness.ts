/* eslint-disable @typescript-eslint/no-explicit-any -- Test-only observation of complete compiled App setup. */
import assert from "node:assert/strict";
import { afterEach } from "node:test";
import { nextTick, toRaw } from "vue";
import { harness, flush, set } from "./auth-static-harness.ts";
import { serviceDraft } from "../src/service-payload.ts";
import type { Spec, Plan } from "../src/api.ts";
const cloneRaw = (value: any): any => {
  const raw = toRaw(value);
  if (Array.isArray(raw)) return raw.map(cloneRaw);
  if (raw && typeof raw === "object")
    return Object.fromEntries(
      Object.entries(raw).map(([k, v]) => [k, cloneRaw(v)]),
    );
  return raw;
};
const cleanup: (() => void)[] = [];
afterEach(() => {
  for (const dispose of cleanup.splice(0)) dispose();
});
export const plain = <T>(value: T): T => JSON.parse(JSON.stringify(value));
export function fixture(): Spec {
  return serviceDraft({
    kind: "http",
    name: "route",
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:19090",
    enabled: true,
    httpAction: "proxy",
    webSocket: true,
    webSocketMaxSeconds: 600,
    httpRedirectURL: "http://127.0.0.1:19090/",
    httpRedirectStatus: 302,
    httpRedirectQuery: "drop",
    site: "docs",
  });
}
export async function setup(source = fixture()) {
  const current: any = {
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    version: 7,
    appliedVersion: 7,
    identityVersion: 3,
    canWrite: true,
    writeBlocked: false,
    canManageAccounts: true,
    canConfigurePrivateNetwork: true,
    canConfigureBackendDNS: true,
    services: [plain(source)],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: {},
  };
  const calls: { path: string; body: Spec }[] = [],
    focused: string[] = [],
    focusBusy: boolean[] = [],
    authCalls: string[] = [];
  let authValid = true;
  let respond = async (_path: string, body: Spec): Promise<Plan> => ({
    id: "synthetic-plan",
    version: s.state.value.version,
    actor: "synthetic-owner",
    before: null,
    after: plain(body),
    digest: "d".repeat(64),
    businessAuthUserCount: 1,
    expires: "2099-01-01T00:00:00Z",
    cancelled: false,
  });
  const host = harness(
    async (path, body) => {
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return plain(current);
      if (path === "http/auth/stage")
        return { id: "c".repeat(48), expires: "2099-01-01T00:00:00Z" };
      if (path === "preview") {
        calls.push({ path, body: plain(body) });
        return respond(path, body);
      }
      if (path === "http/auth/preview") return respond(path, body.spec);
      return {};
    },
    undefined,
    {
      expose: [
        "form",
        "state",
        "network",
        "cors",
        "transfer",
        "busy",
        "serviceComposing",
        "uncertainPlan",
        "plan",
        "key",
        "tried",
        "errorCode",
        "notice",
        "mutations",
        "preview",
        "valid",
        "load",
        "newService",
        "workspace",
        "businessAuthEditor",
        "editingName",
        "serviceEditorVisible",
        "mutationHeld",
      ],
      randomUUID: () => "synthetic-execution-key",
      onFocus: (id) => {
        focused.push(id);
        focusBusy.push(s?.busy.value ?? false);
      },
    },
  );
  const view = host.mount("App.vue");
  const s = view.exposed.value.testState;
  cleanup.push(() => view.app.unmount());
  await flush();
  s.load(source);
  await flush();
  assert.equal(
    s.serviceEditorVisible.value,
    true,
    "actual route and editor admitted",
  );
  focused.length = focusBusy.length = 0;
  const prepareCredentials = async () => {
    const user = host
      .nodes()
      .find((n) => n.props.id === "business-auth-username");
    const password = host
      .nodes()
      .find((n) => n.props.id === "business-auth-password");
    if (
      user &&
      password &&
      s.form.httpAuth &&
      s.form.enabled &&
      !s.mutationHeld.value
    ) {
      await set(user, authValid ? "visitor" : "");
      await set(password, authValid ? "A distinct password 718263" : "");
    }
  };
  await prepareCredentials();
  const change = async (patch: Partial<Spec>) => {
    Object.assign(s.form, patch);
    await nextTick();
    await prepareCredentials();
  };
  const instrument = () => {
    const editor = s.businessAuthEditor.value;
    if (editor && !editor.__observed) {
      const validate = editor.validate,
        preview = editor.preview;
      editor.validate = (...args: any[]) => {
        authCalls.push("validate");
        return validate(...args);
      };
      editor.preview = (...args: any[]) => {
        authCalls.push("preview");
        return preview(...args);
      };
      editor.__observed = true;
    }
  };
  const preview = async (event?: any) => {
    await nextTick();
    instrument();
    await s.preview(event);
    await nextTick();
  };
  const replace = async (copy: boolean, source?: Spec) => {
    if (source && !s.mutationHeld.value) {
      const services = s.state.value.services;
      const index = services.findIndex((x: Spec) => x.name === source.name);
      if (index < 0) services.push(plain(source));
      else services[index] = plain(source);
    }
    if (copy) s.newService(source);
    else s.load(source);
    await nextTick();
    const discard = host
      .nodes()
      .find((n) => n.props.id === "service-draft-discard");
    if (discard) {
      await discard.props.onClick({ preventDefault() {} });
      await flush();
    }
    await nextTick();
    await prepareCredentials();
  };
  return {
    ...s,
    host,
    change,
    preview,
    load: (source: Spec) => replace(false, source),
    newService: (source?: Spec) => replace(true, source),
    flushDraft: nextTick,
    calls,
    focused,
    focusBusy,
    authCalls,
    response: (next: typeof respond) => {
      respond = next;
    },
    setAuthValid: async (valid: boolean) => {
      authValid = valid;
      await prepareCredentials();
    },
    invalidateSession: () => s.workspace.clear(),
    snapshot: () => cloneRaw(s.form),
  };
}
