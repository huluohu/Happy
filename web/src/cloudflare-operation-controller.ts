import { APIError } from "./api.ts";
import {
  cloudflareConfigDigest,
  cloudflareReviewDigest,
} from "./cloudflare-operation-digest.ts";
import {
  decodeCloudflareReview,
  decodeCloudflareJob,
  decodeCloudflareCurrent,
  cloudflareObject,
  cloudflareInstant,
  type CloudflareReview,
  type CloudflareJob,
  type CloudflareCurrent,
} from "./cloudflare-operation-model.ts";
import {
  decodeCloudflareDNSSpec,
  type CloudflareDNSSpec,
} from "./cloudflare-dns-model.ts";
import type {
  CloudflareContext,
  cloudflareRequest,
} from "./cloudflare-operation-api.ts";
export interface CloudflareFlow {
  configDigest: string;
  context: CloudflareContext;
  review: CloudflareReview;
  key: string;
  job: CloudflareJob | null;
  uncertain: boolean;
  dispatched: boolean;
}
export class CloudflareController {
  review: CloudflareReview | null = null;
  flow: CloudflareFlow | null = null;
  observation: CloudflareCurrent | null = null;
  pending = false;
  error = "";
  private epoch = 0;
  private expectedConfigDigest = "";
  private reviewContext: CloudflareContext | null = null;
  private selected: CloudflareDNSSpec | null = null;
  private current: () => CloudflareContext | null;
  private active: () => boolean;
  private request: typeof cloudflareRequest;
  private changed: () => void;
  private now: () => number;
  private cancel: (id: string, c: CloudflareContext) => Promise<unknown>;
  constructor(
    current: () => CloudflareContext | null,
    active: () => boolean,
    request: typeof cloudflareRequest,
    changed: () => void = () => {},
    now: () => number = Date.now,
    cancel: (
      id: string,
      c: CloudflareContext,
    ) => Promise<unknown> = async () => {},
  ) {
    this.current = current;
    this.active = active;
    this.request = request;
    this.changed = changed;
    this.now = now;
    this.cancel = cancel;
  }
  private same(a: CloudflareContext | null, b: CloudflareContext | null) {
    return (
      !!a &&
      !!b &&
      a.session === b.session &&
      a.owner === b.owner &&
      a.identityVersion === b.identityVersion &&
      a.configVersion === b.configVersion
    );
  }
  private valid(c: CloudflareContext, e: number) {
    return e === this.epoch && this.active() && this.same(c, this.current());
  }
  private notify() {
    this.changed();
  }
  private retireReview(r: CloudflareReview, c: CloudflareContext) {
    const live = this.current();
    if (
      live &&
      live.session === c.session &&
      live.owner === c.owner &&
      live.identityVersion === c.identityVersion
    )
      void this.cancel(r.id, c).catch(() => {});
  }
  finish() {
    if (
      this.pending ||
      this.flow?.job?.status !== "succeeded" ||
      this.flow.uncertain
    )
      return;
    this.flow = null;
    this.observation = null;
    this.error = "";
    this.notify();
  }
  retire() {
    if (this.review && this.reviewContext)
      this.retireReview(this.review, this.reviewContext);
    this.epoch++;
    this.review = null;
    this.reviewContext = null;
    this.expectedConfigDigest = "";
    this.selected = null;
    this.observation = null;
    this.error = "";
    this.notify();
  }
  async prepare(spec: unknown, consent: boolean) {
    const c = this.current();
    if (
      !c ||
      !this.active() ||
      this.pending ||
      this.review ||
      this.flow ||
      consent !== true
    )
      return;
    const target = decodeCloudflareDNSSpec(spec);
    if (!target.enabled) return;
    const e = ++this.epoch;
    this.review = null;
    this.reviewContext = null;
    this.pending = true;
    this.error = "";
    this.notify();
    try {
      const r = decodeCloudflareReview(
        await this.request(
          "preview",
          { name: target.name, readConsent: true },
          c,
        ),
      );
      if (!this.valid(c, e)) {
        this.retireReview(r, c);
        return;
      }
      const config = target.cloudflareDNS;
      if (
        r.service !== target.name ||
        r.version !== c.configVersion ||
        r.identityVersion !== c.identityVersion ||
        r.after !== config.content ||
        [
          "provider",
          "credentialRef",
          "zoneId",
          "recordId",
          "recordName",
          "recordType",
        ].some(
          (k) =>
            r[k as keyof CloudflareReview] !== config[k as keyof typeof config],
        ) ||
        cloudflareInstant(r.expires)! <= BigInt(this.now()) * 1000000n
      ) {
        this.retireReview(r, c);
        throw Error("cloudflare_operation_invalid");
      }
      let configDigest: string;
      try {
        configDigest = await cloudflareConfigDigest(target);
        if ((await cloudflareReviewDigest(r, configDigest)) !== r.digest)
          throw Error("cloudflare_operation_invalid");
      } catch (e) {
        this.retireReview(r, c);
        throw e;
      }
      if (!this.valid(c, e)) {
        this.retireReview(r, c);
        return;
      }
      this.expectedConfigDigest = configDigest;
      this.review = r;
      this.reviewContext = { ...c };
      this.selected = target;
    } catch {
      if (this.valid(c, e)) this.error = "request_failed";
    } finally {
      this.pending = false;
      this.notify();
    }
  }
  private accept(value: unknown, f: CloudflareFlow) {
    const v = cloudflareObject(value, ["job"]);
    const j = decodeCloudflareJob(v.job, "receipt"),
      r = f.review;
    if (
      j.cloudflareDNS.configDigest !== f.configDigest ||
      j.planId !== r.id ||
      j.digest !== r.digest ||
      j.service !== r.service ||
      j.version !== r.version ||
      (f.job && (j.id !== f.job.id || j.actor !== f.job.actor)) ||
      [
        "provider",
        "credentialRef",
        "zoneId",
        "recordId",
        "recordName",
        "recordType",
        "before",
        "after",
      ].some(
        (k) =>
          j.cloudflareDNS[k as keyof typeof j.cloudflareDNS] !==
          r[k as keyof CloudflareReview],
      )
    )
      throw Error("cloudflare_operation_invalid");
    if (
      f.job &&
      f.job.status !== "running" &&
      (j.status !== f.job.status || j.code !== f.job.code)
    )
      throw Error("cloudflare_operation_invalid");
    f.job = j;
    f.uncertain = j.status === "unknown";
    // A verified terminal receipt supersedes the lost dispatch response.
    if (j.status === "succeeded") this.error = "";
  }
  async execute() {
    const c = this.current(),
      r = this.review;
    if (
      !c ||
      !r ||
      this.pending ||
      this.flow ||
      !this.active() ||
      !this.same(c, this.reviewContext) ||
      r.noOp
    )
      return;
    const expires = cloudflareInstant(r.expires)!;
    const expired = () => expires <= BigInt(this.now()) * 1000000n;
    if (expired()) {
      // This approval was never sent. Drop only its local review, not a
      // cancellation request or a recovery record for an earlier dispatch.
      this.review = null;
      this.reviewContext = null;
      this.expectedConfigDigest = "";
      this.selected = null;
      this.error = "request_failed";
      this.notify();
      return;
    }
    const f: CloudflareFlow = {
      configDigest: this.expectedConfigDigest,
      context: { ...c },
      review: r,
      key: crypto.randomUUID(),
      job: null,
      uncertain: false,
      dispatched: false,
    };
    this.flow = f;
    this.review = null;
    const e = this.epoch;
    this.pending = true;
    this.notify();
    try {
      const value = await this.request(
        "execute",
        { planId: r.id, key: f.key, confirm: r.id },
        c,
        undefined,
        () => {
          // Authentication can queue this action past the reviewed deadline.
          if (!this.valid(c, e) || expired()) throw Error("retired");
          f.dispatched = true;
          f.uncertain = true;
          this.notify();
        },
      );
      if (this.valid(c, e)) this.accept(value, f);
    } catch (failure) {
      // The exact typed refusal is emitted before the server admits a worker.
      // Lost responses and post-admission expiry must retain the original tuple.
      // Execute checks existing keys before pruning expired plans. Its exact
      // 400 plan_missing is a refusal, unlike a failed receipt lookup.
      // The target fence belongs to an earlier operation.
      const refused =
        failure instanceof APIError &&
        (failure.code === "approval_stale" ||
          ((failure.code === "cloudflare_dns_unknown_fenced" ||
            failure.code === "plan_missing") &&
            !f.job &&
            this.valid(c, e)));
      if (f.dispatched && !refused) f.uncertain = true;
      else if (this.flow === f) this.flow = null;
      if (this.valid(c, e)) this.error = "request_failed";
    } finally {
      this.pending = false;
      this.notify();
    }
  }
  async recover() {
    const c = this.current(),
      f = this.flow;
    if (
      !c ||
      !f ||
      !f.dispatched ||
      this.pending ||
      !this.active() ||
      c.owner !== f.context.owner
    )
      return;
    const e = this.epoch;
    this.pending = true;
    this.notify();
    try {
      const value = await this.request(
        "receipt",
        { planId: f.review.id, key: f.key },
        c,
      );
      if (this.valid(c, e)) this.accept(value, f);
    } catch {
      if (this.valid(c, e)) this.error = "request_failed";
    } finally {
      this.pending = false;
      this.notify();
    }
  }
  async observe(consent: boolean) {
    const c = this.current(),
      f = this.flow;
    if (
      !c ||
      !f?.job ||
      f.job.status !== "unknown" ||
      this.pending ||
      !this.active() ||
      c.owner !== f.context.owner ||
      consent !== true
    )
      return;
    const e = this.epoch;
    // A previous observation cannot stand in for a fresh read that fails.
    this.observation = null;
    this.error = "";
    this.pending = true;
    this.notify();
    try {
      const value = await this.request(
        "read-current",
        { jobId: f.job.id, readConsent: true },
        c,
      );
      if (this.valid(c, e) && this.flow === f)
        this.observation = decodeCloudflareCurrent(value, f.job);
    } catch {
      if (this.valid(c, e)) this.error = "request_failed";
    } finally {
      this.pending = false;
      this.notify();
    }
  }
}

export function copyCloudflareFlow(f: CloudflareFlow): CloudflareFlow {
  return {
    ...f,
    context: { ...f.context },
    review: { ...f.review },
    job: f.job ? { ...f.job, cloudflareDNS: { ...f.job.cloudflareDNS } } : null,
  };
}
