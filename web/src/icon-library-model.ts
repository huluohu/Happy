import { ReadEpoch } from "./request-gate.ts";
export interface IconItem {
  id: string;
  name: string;
  tags: string[];
  hash: string;
  mediaType: "image/svg+xml" | "image/png";
  revision: number;
  deleted: boolean;
  builtin: boolean;
  provenance?: string;
}
export type IconOperation = "import" | "update" | "delete" | "restore";
export interface IconMutation {
  operation: IconOperation;
  id?: string;
  name?: string;
  tags?: string[];
  data?: string;
}
export interface IconPlan {
  id: string;
  operation: IconOperation;
  version: number;
  before: IconItem | null;
  after: IconItem;
  expires: string;
  digest: string;
}
export interface IconRecovery {
  planId: string;
  key: string;
  itemId: string;
  version: number;
}
export interface IconState {
  pending: boolean;
  unknown: boolean;
  awaiting: boolean;
  recovery: IconRecovery | null;
}
export type IconTransport = <T>(path: string, body?: unknown) => Promise<T>;
const customID = /^i-[a-f0-9]{32}$/;
const planID = /^p-[a-f0-9]{32}$/;
const builtinID = /^builtin-[a-z0-9-]{1,48}$/;
const digest = /^[a-f0-9]{64}$/;
const textOK = (s: unknown, max: number): s is string =>
  typeof s === "string" &&
  s.trim() === s &&
  s !== "" &&
  Array.from(s).length <= max &&
  !/[\p{Cc}\p{Cf}\p{Cs}]/u.test(s);
export function validIconDraft(
  name: string,
  tags: string[],
): "name" | "tags" | "" {
  if (!textOK(name, 80)) return "name";
  if (
    tags.length > 12 ||
    tags.some((t) => !textOK(t, 32)) ||
    new Set(tags.map((t) => t.toLowerCase())).size !== tags.length
  )
    return "tags";
  return "";
}
// Search canonical spellings without changing labels or stored metadata.
const iconSearchKey = (text: string) => text.normalize("NFC").toLowerCase();
export function filterIcons(
  items: IconItem[],
  query: string,
  filter: "all" | "custom" | "builtin" | "trash",
): IconItem[] {
  const q = iconSearchKey(query.trim());
  return items.filter(
    (i) =>
      (filter === "trash" ? i.deleted : !i.deleted) &&
      (filter !== "custom" || !i.builtin) &&
      (filter !== "builtin" || i.builtin) &&
      (!q ||
        [i.name, i.id, ...i.tags].some((s) => iconSearchKey(s).includes(q))),
  );
}
export function iconURL(i: IconItem): string {
  return (customID.test(i.id) || builtinID.test(i.id)) && digest.test(i.hash)
    ? `/api/icons/image?id=${i.id}&hash=${i.hash}`
    : "";
}
export function previewIconURL(p: IconPlan): string {
  return planID.test(p.id) ? `/api/icons/preview-image?planId=${p.id}` : "";
}
function record(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function version(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}
function item(v: unknown): IconItem | null {
  if (
    !record(v) ||
    typeof v.id !== "string" ||
    !(customID.test(v.id) || builtinID.test(v.id)) ||
    typeof v.name !== "string" ||
    !Array.isArray(v.tags) ||
    v.tags.some((t) => typeof t !== "string") ||
    validIconDraft(v.name, v.tags) ||
    typeof v.hash !== "string" ||
    !digest.test(v.hash) ||
    !version(v.revision) ||
    typeof v.deleted !== "boolean" ||
    typeof v.builtin !== "boolean" ||
    (v.builtin
      ? !builtinID.test(v.id) || v.revision !== 0 || v.deleted
      : !customID.test(v.id) || v.revision < 1) ||
    (v.mediaType !== "image/svg+xml" && v.mediaType !== "image/png") ||
    (v.provenance !== undefined && !textOK(v.provenance, 160))
  )
    return null;
  return {
    id: v.id,
    name: v.name,
    tags: [...v.tags],
    hash: v.hash,
    mediaType: v.mediaType,
    revision: v.revision,
    deleted: v.deleted,
    builtin: v.builtin,
    ...(v.provenance ? { provenance: v.provenance } : {}),
  };
}
const sameTags = (a: string[], b: string[]) =>
  a.length === b.length && a.every((tag, index) => tag === b[index]);
const sameAsset = (a: IconItem, b: IconItem) =>
  a.hash === b.hash && a.mediaType === b.mediaType;
const sameMetadata = (a: IconItem, b: IconItem) =>
  a.name === b.name &&
  sameTags(a.tags, b.tags) &&
  a.provenance === b.provenance;
function reviewedIconChange(
  mutation: IconMutation,
  original: IconItem | null,
  before: IconItem | null,
  after: IconItem,
): boolean {
  const requested =
    after.name === mutation.name && sameTags(after.tags, mutation.tags ?? []);
  if (mutation.operation === "import")
    return before === null && !after.deleted && requested;
  if (
    !original ||
    original.builtin ||
    !before ||
    before.id !== original.id ||
    after.id !== original.id ||
    before.revision !== original.revision ||
    before.deleted !== original.deleted ||
    !sameAsset(before, original) ||
    !sameMetadata(before, original)
  )
    return false;
  if (mutation.operation === "update")
    return (
      !original.deleted &&
      !after.deleted &&
      requested &&
      after.provenance === original.provenance &&
      (!!mutation.data || sameAsset(after, original))
    );
  const deleting = mutation.operation === "delete";
  return (
    original.deleted !== deleting &&
    after.deleted === deleting &&
    sameMetadata(after, original) &&
    sameAsset(after, original)
  );
}
function recovery(v: IconRecovery | null): IconRecovery | null {
  return v &&
    planID.test(v.planId) &&
    customID.test(v.itemId) &&
    textOK(v.key, 80) &&
    v.key.length >= 16 &&
    version(v.version) &&
    v.version > 0
    ? { ...v }
    : null;
}
function failure(e: unknown): string {
  const code = record(e) ? e.code : undefined;
  return typeof code === "string" &&
    [
      "invalid_icon",
      "icon_forbidden",
      "icon_conflict",
      "icon_duplicate",
      "icon_capacity",
      "icon_expired",
      "icon_not_found",
      "icon_storage_uncertain",
      "icon_storage_unavailable",
    ].includes(code)
    ? code
    : "request_failed";
}
export class IconLibraryController {
  items: IconItem[] = [];
  version: number | null = null;
  storageBlocked = false;
  busy = false;
  uncertain = false;
  plan: IconPlan | null = null;
  recovery: IconRecovery | null = null;
  error = "";
  status = "";
  canManage = false;
  blocked = true;
  private epoch = new ReadEpoch();
  private transport: IconTransport;
  private changed: (state: IconState) => void;
  private newKey: () => string;
  constructor(
    transport: IconTransport,
    changed: (state: IconState) => void,
    newKey: () => string = () => crypto.randomUUID(),
  ) {
    this.transport = transport;
    this.changed = changed;
    this.newKey = newKey;
  }
  private emit() {
    this.changed({
      pending: this.busy && !!this.recovery,
      unknown: this.uncertain,
      awaiting: !!this.plan && !this.recovery,
      recovery: this.recovery ? { ...this.recovery } : null,
    });
  }
  get locked() {
    return (
      this.busy ||
      this.uncertain ||
      !!this.recovery ||
      !this.canManage ||
      this.blocked ||
      this.storageBlocked
    );
  }
  configure(canManage: boolean, blocked: boolean) {
    const lost = (!canManage && this.canManage) || (blocked && !this.blocked);
    this.canManage = canManage;
    this.blocked = blocked;
    if (lost) this.suspend();
  }
  discardDraft() {
    this.suspend();
  }
  suspend() {
    this.epoch.invalidate();
    this.busy = false;
    this.plan = null;
    if (this.recovery) this.uncertain = true;
    this.emit();
  }
  deactivate() {
    this.items = [];
    this.version = null;
    this.suspend();
  }
  reset(saved: IconRecovery | null) {
    this.epoch.invalidate();
    this.items = [];
    this.version = null;
    this.storageBlocked = false;
    this.plan = null;
    this.busy = false;
    this.error = "";
    this.status = "";
    this.recovery = recovery(saved);
    this.uncertain = !!saved;
    if (saved && !this.recovery) this.error = "icon_storage_uncertain";
    this.emit();
  }
  async load() {
    if (this.busy) return;
    const token = this.epoch.begin();
    this.busy = true;
    this.error = "";
    try {
      const v = await this.transport<unknown>("icons");
      if (!this.epoch.accepts(token)) return;
      if (
        !record(v) ||
        !version(v.version) ||
        !Array.isArray(v.items) ||
        v.items.length > 128 ||
        typeof v.blocked !== "boolean"
      )
        throw Error("invalid snapshot");
      const values = v.items.map(item);
      if (
        values.some((i) => !i || i.revision > (v.version as number)) ||
        new Set(values.map((i) => i?.id)).size !== values.length
      )
        throw Error("invalid snapshot");
      if (this.version !== v.version) this.plan = null;
      this.items = values as IconItem[];
      this.version = v.version;
      this.storageBlocked = v.blocked;
    } catch (e) {
      if (this.epoch.accepts(token)) {
        this.error = failure(e);
        if (this.error === "icon_storage_unavailable") {
          this.items = [];
          this.version = null;
          this.plan = null;
          this.storageBlocked = true;
        }
      }
    } finally {
      if (this.epoch.accepts(token)) {
        this.busy = false;
        this.emit();
      }
    }
  }
  async preview(m: IconMutation) {
    if (this.locked || this.plan || this.version === null) return;
    const token = this.epoch.begin(),
      expected = this.version,
      mutation = structuredClone(m),
      original = item(this.items.find((i) => i.id === mutation.id));
    this.busy = true;
    this.error = "";
    this.status = "";
    try {
      const p = await this.transport<unknown>("icons/preview", {
        ...mutation,
        version: expected,
      });
      if (!this.epoch.accepts(token)) return;
      if (
        !record(p) ||
        typeof p.id !== "string" ||
        !planID.test(p.id) ||
        p.version !== expected ||
        p.operation !== mutation.operation ||
        typeof p.expires !== "string" ||
        !Number.isFinite(Date.parse(p.expires)) ||
        typeof p.digest !== "string" ||
        !digest.test(p.digest)
      )
        throw Error("invalid plan");
      const after = item(p.after),
        before = p.before === null ? null : item(p.before);
      if (
        !after ||
        after.builtin ||
        after.revision !== expected + 1 ||
        (mutation.operation === "import" &&
          (p.before !== null || this.items.some((i) => i.id === after.id))) ||
        !reviewedIconChange(mutation, original, before, after)
      )
        throw Error("invalid plan");
      this.plan = {
        id: p.id,
        operation: m.operation,
        version: expected,
        before,
        after,
        expires: p.expires,
        digest: p.digest,
      };
    } catch (e) {
      if (this.epoch.accepts(token)) this.error = failure(e);
    } finally {
      if (this.epoch.accepts(token)) {
        this.busy = false;
        this.emit();
      }
    }
  }
  async cancel() {
    if (this.busy || this.recovery || !this.plan) return;
    const p = this.plan,
      token = this.epoch.begin();
    this.busy = true;
    this.error = "";
    try {
      await this.transport("icons/cancel", { planId: p.id });
      if (this.epoch.accepts(token)) this.plan = null;
    } catch (e) {
      if (this.epoch.accepts(token)) {
        this.error = failure(e);
        if (["icon_not_found", "icon_expired"].includes(this.error))
          this.plan = null;
      }
    } finally {
      if (this.epoch.accepts(token)) {
        this.busy = false;
        this.emit();
      }
    }
  }
  private receiptMatches(v: unknown): boolean {
    return (
      !!this.recovery &&
      record(v) &&
      typeof v.id === "string" &&
      /^r-[a-f0-9]{32}$/.test(v.id) &&
      v.planId === this.recovery.planId &&
      v.itemId === this.recovery.itemId &&
      v.version === this.recovery.version &&
      v.status === "succeeded"
    );
  }
  private settled() {
    this.recovery = null;
    this.plan = null;
    this.uncertain = false;
    this.status = "saved";
    this.error = "";
  }
  expire(): boolean {
    if (
      !this.plan ||
      this.recovery ||
      Date.parse(this.plan.expires) > Date.now()
    )
      return false;
    this.error = "icon_expired";
    return true;
  }
  async execute(): Promise<boolean> {
    if (this.locked || !this.plan || this.expire()) return false;
    const p = this.plan,
      token = this.epoch.begin();
    this.recovery = {
      planId: p.id,
      key: this.newKey(),
      itemId: p.after.id,
      version: p.version + 1,
    };
    this.busy = true;
    this.error = "";
    this.emit();
    try {
      const v = await this.transport<unknown>("icons/execute", {
        planId: p.id,
        key: this.recovery.key,
        confirm: true,
      });
      if (!this.epoch.accepts(token)) return false;
      if (!this.receiptMatches(v)) throw Error("unmatched receipt");
      this.settled();
      return true;
    } catch (e) {
      if (this.epoch.accepts(token)) {
        this.error = failure(e);
        this.uncertain = ![
          "invalid_icon",
          "icon_forbidden",
          "icon_conflict",
          "icon_duplicate",
          "icon_capacity",
          "icon_expired",
          "icon_not_found",
        ].includes(this.error);
        if (!this.uncertain) {
          this.recovery = null;
          this.plan = null;
        }
      }
      return false;
    } finally {
      if (this.epoch.accepts(token)) {
        this.busy = false;
        this.emit();
      }
    }
  }
  async check(): Promise<boolean> {
    if (this.busy || !this.recovery) return false;
    const token = this.epoch.begin(),
      saved = { ...this.recovery };
    this.busy = true;
    this.error = "";
    try {
      const v = await this.transport<unknown>("icons/receipt", {
        planId: saved.planId,
        key: saved.key,
      });
      if (!this.epoch.accepts(token)) return false;
      if (!this.receiptMatches(v)) throw Error("unmatched receipt");
      this.settled();
      return true;
    } catch (e) {
      if (this.epoch.accepts(token)) {
        this.error = failure(e);
        this.uncertain = true;
      }
      return false;
    } finally {
      if (this.epoch.accepts(token)) {
        this.busy = false;
        this.emit();
      }
    }
  }
}
