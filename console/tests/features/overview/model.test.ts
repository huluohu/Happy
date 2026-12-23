import { describe, expect, it } from "vitest";
import {
  attentionItems,
  clockFor,
  formatMoment,
  jobAction,
  jobModule,
  jobResult,
  parseOverview,
  serviceState,
  type Overview,
  type OverviewService,
} from "../../../src/features/overview/model";

export const overview: Overview = {
  observedAt: "2026-12-23T10:42:00Z",
  publicAddress: "203.0.113.10",
  publicAddressAt: "2026-12-23T10:30:00Z",
  services: [
    {
      name: "web",
      kind: "http",
      enabled: true,
      runtime: "listening",
      needsAttention: false,
    },
    {
      name: "relay",
      kind: "tcp",
      enabled: true,
      runtime: "failed",
      needsAttention: true,
    },
    {
      name: "off",
      kind: "tcp",
      enabled: false,
      runtime: "stopped",
      needsAttention: false,
    },
    {
      name: "waking",
      kind: "tcp",
      enabled: true,
      runtime: "starting",
      needsAttention: false,
    },
  ],
  jobs: [
    {
      id: "job-1",
      operation: "ddns.fixture_sync",
      status: "succeeded",
      at: "2026-12-23T10:40:00Z",
      serviceName: "home",
    },
  ],
  attention: [
    { message: "service_failed", service: "relay" },
    { message: "job_unknown", service: "relay", job: "job-9" },
  ],
  counts: { services: 4, running: 1, failedJobs: 1, todayJobs: 2 },
};

describe("reading the overview", () => {
  it("takes what the server sends and drops what it does not need", () => {
    expect(parseOverview(overview)).toEqual(overview);
    expect(
      parseOverview({ ...overview, publicAddressAt: undefined })
        .publicAddressAt,
    ).toBeNull();
  });

  it("refuses an overview it cannot trust", () => {
    const refused = [
      null,
      {},
      { ...overview, counts: { services: "4" } },
      { ...overview, counts: { ...overview.counts, running: -1 } },
      { ...overview, services: [{ name: "web" }] },
      { ...overview, services: [{ ...overview.services[0], enabled: "yes" }] },
      { ...overview, jobs: [{ id: "job-1" }] },
      { ...overview, attention: [{ code: "service_failed" }] },
      { ...overview, attention: "none" },
    ];
    for (const bad of refused)
      expect(() => parseOverview(bad), JSON.stringify(bad)).toThrow(
        "overview_invalid",
      );
  });
});

describe("how things look", () => {
  const service = (patch: Partial<OverviewService>): OverviewService => ({
    name: "web",
    kind: "http",
    enabled: true,
    runtime: "listening",
    needsAttention: false,
    ...patch,
  });

  it("reads a service as running, changing, stopped, out of use or wrong", () => {
    expect(serviceState(service({}))).toEqual({ tone: "ok", label: "running" });
    expect(
      serviceState(service({ runtime: "failed", needsAttention: true })),
    ).toEqual({ tone: "bad", label: "failed" });
    expect(serviceState(service({ runtime: "starting" }))).toEqual({
      tone: "warn",
      label: "changing",
    });
    expect(serviceState(service({ runtime: "stopping" }))).toEqual({
      tone: "warn",
      label: "changing",
    });
    expect(
      serviceState(service({ runtime: "stopped", needsAttention: true })),
    ).toEqual({ tone: "warn", label: "stopped" });
    expect(
      serviceState(
        service({ enabled: false, runtime: "stopped", needsAttention: false }),
      ),
    ).toEqual({ tone: "muted", label: "disabled" });
    // Disabled in the configuration but still up: the server flags it.
    expect(
      serviceState(
        service({ enabled: false, runtime: "listening", needsAttention: true }),
      ),
    ).toEqual({ tone: "warn", label: "stillRunning" });
  });

  it("reads how a job ended, and passes an unknown status through", () => {
    expect(jobResult("succeeded")).toEqual({ tone: "ok", label: "succeeded" });
    expect(jobResult("failed")).toEqual({ tone: "bad", label: "failed" });
    expect(jobResult("unknown")).toEqual({ tone: "warn", label: "unknown" });
    expect(jobResult("running")).toEqual({ tone: "warn", label: "running" });
    expect(jobResult("paused")).toEqual({ tone: "muted", label: "paused" });
  });

  it("words each thing that needs attention, with what it concerns", () => {
    expect(attentionItems(overview.attention)).toEqual([
      {
        tone: "bad",
        key: "overview.attentionItem.service_failed",
        named: { service: "relay" },
      },
      {
        tone: "warn",
        key: "overview.attentionItem.job_unknown_service",
        named: { service: "relay" },
      },
    ]);
    expect(
      attentionItems([
        { message: "job_failed" },
        { message: "job_unknown" },
        { message: "service_still_running", service: "old" },
        { message: "something_new" },
      ]),
    ).toEqual([
      { tone: "bad", key: "overview.attentionItem.job_failed_bare", named: {} },
      { tone: "warn", key: "overview.attentionItem.job_unknown", named: {} },
      {
        tone: "warn",
        key: "overview.attentionItem.service_still_running",
        named: { service: "old" },
      },
      {
        tone: "warn",
        key: "overview.attentionItem.other",
        named: { code: "something_new" },
      },
    ]);
  });

  it("places a job in its module and shows what it did", () => {
    expect(jobModule("ddns.fixture_sync")).toBe("shell.nav.ddns");
    expect(jobModule("stun.binding")).toBe("shell.nav.stun");
    expect(jobModule("identity.setup")).toBe("overview.module.identity");
    expect(jobModule("docker.start")).toBe("shell.nav.docker");
    expect(jobModule("teleport.open")).toBeNull();
    expect(jobAction("ddns.fixture_sync")).toBe("fixture_sync");
    expect(jobAction("identity.setup")).toBe("setup");
    expect(jobAction("refresh")).toBe("refresh");
  });
});

describe("times on the overview", () => {
  const clock = clockFor("en-GB", new Date("2026-12-23T12:00:00"));

  it("reads today's moments as a time and older ones with their day", () => {
    expect(formatMoment("2026-12-23T10:42:00", clock)).toMatch(/^\d{2}:\d{2}$/);
    expect(formatMoment("2026-12-22T21:10:00", clock)).toMatch(
      /^22 Dec,? \d{2}:\d{2}$/,
    );
    expect(formatMoment("not a time", clock)).toBe("not a time");
  });

  it("follows the interface language", () => {
    expect(
      formatMoment(
        "2026-12-22T21:10:00",
        clockFor("zh-Hans", new Date("2026-12-23T12:00:00")),
      ),
    ).toMatch(/^12月22日 \d{2}:\d{2}$/);
  });
});
