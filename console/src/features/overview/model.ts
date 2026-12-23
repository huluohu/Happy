import { request } from "../../app/api";

/** How something looks on the overview: fine, worth a look, wrong, or out of use. */
export type Tone = "ok" | "warn" | "bad" | "muted";

export interface OverviewService {
  name: string;
  kind: string;
  enabled: boolean;
  runtime: string;
  needsAttention: boolean;
}

export interface OverviewJob {
  id: string;
  operation: string;
  status: string;
  at: string;
  serviceName: string;
}

/** One thing worth acting on, as the server names it. */
export interface OverviewAttention {
  message: string;
  service?: string;
  job?: string;
}

export interface Overview {
  observedAt: string;
  publicAddress: string;
  publicAddressAt: string | null;
  services: OverviewService[];
  jobs: OverviewJob[];
  attention: OverviewAttention[];
  counts: {
    services: number;
    running: number;
    failedJobs: number;
    todayJobs: number;
  };
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null;
const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;
const isFlag = (value: unknown): value is boolean => typeof value === "boolean";

/** Reads what `GET /api/overview` answers; refuses anything it cannot trust. */
export function parseOverview(value: unknown): Overview {
  const invalid = () => new Error("overview_invalid");
  if (
    !isRecord(value) ||
    !isText(value.observedAt) ||
    !isText(value.publicAddress)
  )
    throw invalid();
  const { publicAddressAt, services, jobs, attention, counts } = value;
  if (
    !(
      publicAddressAt === undefined ||
      publicAddressAt === null ||
      isText(publicAddressAt)
    ) ||
    !Array.isArray(services) ||
    !Array.isArray(jobs) ||
    !Array.isArray(attention) ||
    !isRecord(counts) ||
    !isCount(counts.services) ||
    !isCount(counts.running) ||
    !isCount(counts.failedJobs) ||
    !isCount(counts.todayJobs)
  ) {
    throw invalid();
  }
  return {
    observedAt: value.observedAt,
    publicAddress: value.publicAddress,
    publicAddressAt: isText(publicAddressAt) ? publicAddressAt : null,
    services: services.map((service) => {
      if (
        !isRecord(service) ||
        !isText(service.name) ||
        !isText(service.kind) ||
        !isText(service.runtime)
      )
        throw invalid();
      if (!isFlag(service.enabled) || !isFlag(service.needsAttention))
        throw invalid();
      return {
        name: service.name,
        kind: service.kind,
        enabled: service.enabled,
        runtime: service.runtime,
        needsAttention: service.needsAttention,
      };
    }),
    jobs: jobs.map((job) => {
      if (
        !isRecord(job) ||
        !isText(job.id) ||
        !isText(job.operation) ||
        !isText(job.status) ||
        !isText(job.at) ||
        !isText(job.serviceName)
      )
        throw invalid();
      return {
        id: job.id,
        operation: job.operation,
        status: job.status,
        at: job.at,
        serviceName: job.serviceName,
      };
    }),
    attention: attention.map((item) => {
      if (!isRecord(item) || !isText(item.message)) throw invalid();
      const named: OverviewAttention = { message: item.message };
      if (isText(item.service) && item.service) named.service = item.service;
      if (isText(item.job) && item.job) named.job = item.job;
      return named;
    }),
    counts: {
      services: counts.services,
      running: counts.running,
      failedJobs: counts.failedJobs,
      todayJobs: counts.todayJobs,
    },
  };
}

export function fetchOverview(): Promise<Overview> {
  return request<unknown>("/api/overview").then(parseOverview);
}

export interface State {
  tone: Tone;
  /** Message key under `overview.state`; a raw status when the code is not known. */
  label: string;
}

/** Running, changing, stopped, out of use or wrong: what a service's state is to a reader. */
export function serviceState(service: OverviewService): State {
  if (service.runtime === "failed") return { tone: "bad", label: "failed" };
  if (service.runtime === "starting" || service.runtime === "stopping")
    return { tone: "warn", label: "changing" };
  if (service.needsAttention)
    return {
      tone: "warn",
      label: service.enabled ? "stopped" : "stillRunning",
    };
  if (!service.enabled) return { tone: "muted", label: "disabled" };
  return { tone: "ok", label: "running" };
}

/** How a job ended. One still going is neither fine nor wrong yet. */
export function jobResult(status: string): State {
  switch (status) {
    case "succeeded":
      return { tone: "ok", label: "succeeded" };
    case "failed":
      return { tone: "bad", label: "failed" };
    case "unknown":
    case "running":
      return { tone: "warn", label: status };
  }
  return { tone: "muted", label: status };
}

/** One thing that needs attention: how it looks and what to say about it. */
export interface Attention {
  tone: Tone;
  /** Message key; `named` holds what the message interpolates. */
  key: string;
  named: Record<string, string>;
}

export function attentionItems(items: OverviewAttention[]): Attention[] {
  return items.map((item) => {
    const service = item.service ?? "";
    const said = (key: string, named: Record<string, string> = {}) => ({
      key: `overview.attentionItem.${key}`,
      named,
    });
    const named = (key: string) => said(key, { service });
    switch (item.message) {
      case "service_failed":
        return { tone: "bad", ...named("service_failed") };
      case "service_not_running":
        return { tone: "warn", ...named("service_not_running") };
      case "service_still_running":
        return { tone: "warn", ...named("service_still_running") };
      case "job_failed":
        return {
          tone: "bad",
          ...(service ? named("job_failed") : said("job_failed_bare")),
        };
      case "job_unknown":
        return {
          tone: "warn",
          ...(service ? named("job_unknown_service") : said("job_unknown")),
        };
    }
    return { tone: "warn", ...said("other", { code: item.message }) };
  });
}

const modules: Record<string, string> = {
  ddns: "shell.nav.ddns",
  stun: "shell.nav.stun",
  cloudflared: "shell.nav.cloudflare",
  docker: "shell.nav.docker",
  terminal: "shell.nav.terminal",
  ftp: "shell.nav.ftp",
  webdav: "shell.nav.webdav",
  smb: "shell.nav.smb",
  rclone: "shell.nav.rclone",
  files: "shell.nav.files",
  dlna: "shell.nav.dlna",
  wol: "shell.nav.wol",
  grpc: "shell.nav.grpc",
  schedule: "shell.nav.schedule",
  identity: "overview.module.identity",
};

/** Which module a job belongs to, as a message key; null when the code is not known. */
export function jobModule(operation: string): string | null {
  return modules[operation.split(/[.-]/)[0]] ?? null;
}

/** The part of an operation code after its module, as a reader sees it: `ddns.fixture_sync` → `fixture_sync`. */
export function jobAction(operation: string): string {
  const cut = operation.search(/[.-]/);
  return cut === -1 ? operation : operation.slice(cut + 1);
}

export interface Clock {
  now: Date;
  /** A time of day in the interface language. */
  time(date: Date): string;
  /** A day in the interface language, without the time. */
  day(date: Date): string;
}

const sameDay = (a: Date, b: Date) =>
  a.getFullYear() === b.getFullYear() &&
  a.getMonth() === b.getMonth() &&
  a.getDate() === b.getDate();

/** Today's moments read as a time, older ones with their day. An unreadable one reads as it came. */
export function formatMoment(iso: string, clock: Clock): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return sameDay(date, clock.now)
    ? clock.time(date)
    : `${clock.day(date)} ${clock.time(date)}`;
}

/** A moment that may be missing. */
export function formatMomentOrNull(
  iso: string | null,
  clock: Clock,
): string | null {
  return iso ? formatMoment(iso, clock) : null;
}

/** The clock the page uses: `Intl` for the interface language, the real time for "today". */
export function clockFor(language: string, now = new Date()): Clock {
  const time = new Intl.DateTimeFormat(language, {
    hour: "2-digit",
    minute: "2-digit",
  });
  const day = new Intl.DateTimeFormat(language, {
    month: "short",
    day: "numeric",
  });
  return {
    now,
    time: (date) => time.format(date),
    day: (date) => day.format(date),
  };
}
