import { describe, expect, it } from "vitest";
import type { StoredSpec } from "../../../../src/features/services/model";
import {
  changes,
  draftOf,
  draftProblems,
  newSiteDraft,
  parseWebService,
  payload,
  validBusinessHost,
  validPathPrefix,
  validRedirectURL,
  webServices,
} from "../../../../src/features/sites/web/model";

const proxy = {
  kind: "http",
  name: "nas",
  listen: "127.0.0.1:18080",
  target: "127.0.0.1:19090",
  enabled: true,
  httpHost: "nas.example.com:18080",
};

describe("the web services list", () => {
  it("is the http and static kinds, with the action and the host without its port", () => {
    const list = webServices({
      services: [
        proxy,
        {
          kind: "static",
          name: "docs",
          listen: "127.0.0.1:18081",
          target: "",
          enabled: false,
          site: "docs",
          httpHost: "docs.example.com:18081",
        },
        {
          kind: "tcp",
          name: "relay",
          listen: "127.0.0.1:18110",
          target: "127.0.0.1:19110",
          enabled: true,
        },
      ] as unknown as StoredSpec[],
    });
    expect(list.map((site) => site.name)).toEqual(["nas", "docs"]);
    expect(list[0]).toMatchObject({
      action: "proxy",
      httpHost: "nas.example.com",
      advanced: [],
    });
    expect(list[1]).toMatchObject({ kind: "static", site: "docs" });
  });

  it("names the advanced fields it leaves alone", () => {
    const site = parseWebService({
      ...proxy,
      httpCORS: { origins: ["https://a.example.com"], methods: ["GET"] },
      network: {
        mode: "private-v1",
        sourceCIDRs: ["10.0.0.0/8"],
        targetCIDR: "10.0.0.0/8",
      },
    } as unknown as StoredSpec);
    expect(site.advanced).toEqual(["httpCORS", "network"]);
  });
});

describe("the form's own checks", () => {
  it("accepts lowercase business hosts with two labels and a sane wildcard", () => {
    expect(validBusinessHost("nas.example.com")).toBe(true);
    expect(validBusinessHost("*.example.com")).toBe(true);
    expect(validBusinessHost("NAS.example.com")).toBe(false);
    expect(validBusinessHost("192.168.1.1")).toBe(false);
    expect(validBusinessHost("app.localhost")).toBe(false);
    expect(validBusinessHost("onedot")).toBe(false);
    expect(validBusinessHost("*.localhost")).toBe(false);
  });

  it("checks the path prefix in the server's own shape", () => {
    expect(validPathPrefix("")).toBe(true);
    expect(validPathPrefix("/api")).toBe(true);
    expect(validPathPrefix("api")).toBe(false);
    expect(validPathPrefix("/api/")).toBe(false);
    expect(validPathPrefix("/a//b")).toBe(false);
    expect(validPathPrefix("/a/../b")).toBe(false);
    expect(validPathPrefix("/a%b")).toBe(false);
  });

  it("checks the redirect URL against its own target", () => {
    expect(
      validRedirectURL(
        "https://www.example.com:19090/away",
        "www.example.com",
        "19090",
        "drop",
      ),
    ).toBe(true);
    // The URL's authority is compared literally, port included.
    expect(
      validRedirectURL(
        "https://www.example.com/away",
        "www.example.com",
        "19090",
        "drop",
      ),
    ).toBe(false);
    expect(
      validRedirectURL(
        "https://www.example.com/away",
        "www.example.com",
        "",
        "drop",
      ),
    ).toBe(false);
    expect(
      validRedirectURL(
        "https://www.example.com/away?q=1",
        "www.example.com",
        "19090",
        "preserve",
      ),
    ).toBe(false);
    expect(
      validRedirectURL(
        "ftp://www.example.com/away",
        "www.example.com",
        "19090",
        "drop",
      ),
    ).toBe(false);
    expect(
      validRedirectURL(
        "https://www.example.com/",
        "www.example.com",
        "19090",
        "drop",
      ),
    ).toBe(false);
  });

  it("refuses a draft that would not pass the server, before it is asked", () => {
    const draft: Parameters<typeof draftProblems>[0] = {
      ...newSiteDraft(),
      name: "nas",
      listenPort: "18080",
      targetHost: "127.0.0.1",
      targetPort: "19090",
      httpHost: "nas.example.com",
    };
    expect(draftProblems(draft, [], "127.0.0.1:16667")).toEqual({});
    expect(
      draftProblems({ ...draft, name: "relay" }, ["relay"], "x"),
    ).toMatchObject({ name: "name_taken" });
    expect(
      draftProblems({ ...draft, targetPort: "16667" }, [], "127.0.0.1:16667"),
    ).toMatchObject({ targetPort: "management_target" });
    // A redirect onto its own listener is a loop the server refuses too.
    expect(
      draftProblems(
        {
          ...draft,
          action: "redirect",
          redirectURL: "https://nas.example.com/away",
          targetHost: "nas.example.com",
          targetPort: "18080",
        },
        [],
        "x",
      ),
    ).toMatchObject({ targetPort: "redirect_loop" });
    expect(
      draftProblems(
        {
          ...draft,
          action: "redirect",
          redirectURL: "https://x.com/a",
          targetHost: "nas.example.com",
          targetPort: "19090",
        },
        [],
        "x",
      ),
    ).toMatchObject({ redirectURL: "redirect_invalid" });
  });
});

describe("the payload", () => {
  it("joins the business host with the listen port and keeps the rest", () => {
    const site = parseWebService(proxy as unknown as StoredSpec);
    const sent = payload({ ...draftOf(site), webSocketMaxSeconds: "" }, site);
    expect(sent).toMatchObject({
      kind: "http",
      httpHost: "nas.example.com:18080",
      listen: "127.0.0.1:18080",
      target: "127.0.0.1:19090",
    });
  });

  it("strips the fields a shape forbids, so the service can change shape", () => {
    const withExtras = parseWebService({
      ...proxy,
      upstreamScheme: "https",
      tlsServerName: "up.example.com",
      webSocket: true,
      webSocketMaxSeconds: 600,
      httpCORS: { origins: ["https://a.example.com"], methods: ["GET"] },
    } as unknown as StoredSpec);
    const sent = payload(
      {
        ...draftOf(withExtras),
        action: "redirect",
        redirectURL: "https://www.example.com/away",
        targetHost: "www.example.com",
        targetPort: "19090",
        redirectStatus: 308,
      },
      withExtras,
    );
    expect(sent.httpRedirectURL).toBe("https://www.example.com/away");
    expect(sent.httpRedirectStatus).toBe(308);
    expect("upstreamScheme" in sent).toBe(false);
    expect("tlsServerName" in sent).toBe(false);
    expect("webSocket" in sent).toBe(false);
    expect("httpCORS" in sent).toBe(false);
    expect(sent.httpForwardHeaders).toBe("strip");
  });

  it("turns a text reply off the target and carries the policy", () => {
    const site = parseWebService(proxy as unknown as StoredSpec);
    const sent = payload(
      { ...draftOf(site), action: "text", textStatus: 410, textBody: "gone" },
      site,
    );
    expect(sent.target).toBe("");
    expect(sent.httpText).toEqual({
      version: "constant-v1",
      status: 410,
      body: "gone",
    });
  });

  it("writes the plaintext policy, and denies carry no query", () => {
    const site = parseWebService(proxy as unknown as StoredSpec);
    const sent = payload(
      { ...draftOf(site), plaintextMode: "deny", plaintextQuery: "drop" },
      site,
    );
    expect(sent.httpPlaintext).toEqual({ mode: "deny", query: "" });
    const kept = payload(
      { ...draftOf(site), plaintextMode: "redirect", plaintextQuery: "drop" },
      site,
    );
    expect(kept.httpPlaintext).toEqual({ mode: "redirect", query: "drop" });
  });
});

describe("what a change alters", () => {
  it("lists the fields that differ for the review", () => {
    const before = parseWebService(proxy as unknown as StoredSpec);
    const after = parseWebService({
      ...proxy,
      enabled: false,
      httpHost: "api.example.com:18080",
    } as unknown as StoredSpec);
    const list = changes(before, after);
    expect(list).toMatchObject([
      {
        field: "httpHost",
        before: "nas.example.com",
        after: "api.example.com",
      },
      { field: "enabled", before: "on", after: "off" },
    ]);
    // A service born now says nothing about its kind.
    const created = changes(null, before);
    expect(created.some((change) => change.field === "kind")).toBe(false);
    expect(created.some((change) => change.field === "name")).toBe(true);
  });
});
