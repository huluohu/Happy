import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush } from "./auth-static-harness.ts";
import { localeKeys, messages } from "../src/locales.ts";

test("certificate report shows the read-only renewal hint and accepts an older response", async (t) => {
  const h = harness(async () => {
    throw Error("unexpected network");
  });
  const report = {
    currentlyValid: true,
    certificates: [],
    hostnameStatus: "not_checked",
    chainStatus: "incomplete",
  };
  const view = h.mount("CertificateReport.vue", { locale: "en", report });
  t.after(() => view.app.unmount());
  await flush();
  assert.ok(
    !h
      .nodes()
      .some((n) => n.props["data-testid"] === "certificate-renewal-window"),
  );
  for (const state of ["upcoming", "due", "expired"]) {
    view.props.report = {
      ...report,
      renewalWindow: { startsAt: "2026-11-25T08:30:00Z", status: state },
    };
    await flush();
    const panel = h
      .nodes()
      .find((n) => n.props["data-testid"] === "certificate-renewal-window");
    assert.ok(panel, "renewal hint should be visible");
    assert.equal(panel.props["data-status"], state);
    assert.ok(
      h.nodes().some((n) => n.props.datetime === "2026-11-25T08:30:00Z"),
    );
    assert.ok(
      h
        .nodes()
        .some(
          (n) =>
            n.text ===
            "Based on the certificate lifetime. No automatic renewal is configured by this report.",
        ),
    );
  }
  for (const locale of localeKeys) {
    view.props.locale = locale;
    await flush();
    assert.ok(
      h
        .nodes()
        .some((n) => n.text === messages[locale].certificateRenewalWindowHint),
    );
    assert.ok(
      h
        .nodes()
        .some((n) =>
          n.text?.includes(messages[locale].certificateRenewalWindow_expired),
        ),
    );
  }
});
