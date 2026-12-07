// Native loopback end-to-end witness. All credentials belong to its synthetic seed.
import { spawn } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const [binary, url, temp, mappingDirectory, handoff] = process.argv.slice(2);
if (!binary || !/^http:\/\/127\.0\.0\.1:\d+$/.test(url) || !temp) {
  throw new Error(
    "only the native loopback qualification fixture is supported",
  );
}
const data = await mkdtemp(join(temp, "chromium-"));
const proc = spawn(
  binary,
  [
    "--no-sandbox",
    "--no-first-run",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    "--no-proxy-server",
    "--remote-debugging-address=127.0.0.1",
    "--remote-debugging-port=0",
    `--user-data-dir=${data}`,
    url,
  ],
  { stdio: "ignore" },
);
let ws;
async function until(fn, what) {
  const end = Date.now() + 7000;
  while (Date.now() < end) {
    try {
      const value = await fn();
      if (value) return value;
    } catch {
      /* Chromium and UI boot asynchronously. */
    }
    await sleep(45);
  }
  throw new Error("Chromium did not reach " + what);
}
try {
  const address = await until(async () => {
    const [port] = (
      await readFile(join(data, "DevToolsActivePort"), "utf8")
    ).split("\n");
    if (!/^\d+$/.test(port)) return;
    const list = await (
      await fetch("http://127.0.0.1:" + port + "/json/list")
    ).json();
    return list.find((page) => page.type === "page" && page.url.startsWith(url))
      ?.webSocketDebuggerUrl;
  }, "Happy's actual tab");
  ws = new WebSocket(address);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve, { once: true });
    ws.addEventListener("error", reject, { once: true });
  });
  let id = 0;
  const pending = new Map();
  ws.addEventListener("message", ({ data }) => {
    const v = JSON.parse(data);
    const receiver = pending.get(v.id);
    if (receiver) {
      pending.delete(v.id);
      receiver(v);
    }
  });
  async function evalInPage(expression) {
    const next = ++id;
    const promise = new Promise((resolve) => pending.set(next, resolve));
    ws.send(
      JSON.stringify({
        id: next,
        method: "Runtime.evaluate",
        params: {
          expression,
          returnByValue: true,
          awaitPromise: true,
        },
      }),
    );
    const v = await promise;
    if (v.error || v.result.exceptionDetails)
      throw new Error("page evaluation failed");
    return v.result.result.value;
  }
  const input = (selector, value) => `(() => {
    const x=document.querySelector(${JSON.stringify(selector)});
    if(!x) return false;
    x.value=${JSON.stringify(value)};
    x.dispatchEvent(new Event("input",{bubbles:true}));
    return true;
  })()`;
  const click = (selector) => `(() => {
    const x=document.querySelector(${JSON.stringify(selector)});
    if(!x || x.disabled || !x.getClientRects().length) return false;
    x.click();
    return true;
  })()`;
  const testStatus = (words) => `(() => {
    const panel=document.querySelector("#frontend-pair-renewal");
    const s=document.querySelector("#frontend-pair-renewal-status")?.textContent || "";
    return !!panel?.getClientRects().length && panel.textContent.includes("owned.test, edge.owned.test")
      && ${JSON.stringify(words)}.some(word=>s.includes(word));
  })()`;
  await until(
    () => evalInPage(input("#login-username", "fixture-owner")),
    "owner login name",
  );
  await until(
    () =>
      evalInPage(
        input(
          "#login-password",
          "synthetic local native frontend fixture password",
        ),
      ),
    "owner login password",
  );
  await until(
    () => evalInPage(click("form:has(#login-password) button.primary")),
    "owner login action",
  );
  await until(
    () => evalInPage(click("#services-open-web")),
    "existing reverse proxy tab",
  );
  if (handoff === "revoke") {
    await until(
      () => evalInPage(click("#frontend-pair-handoff-revoke")),
      "open remote-only revocation review",
    );
    await until(
      () =>
        evalInPage(`(() => {
        const text = document.querySelector("#frontend-pair-renewal-review")?.textContent ?? "";
        return text.includes("接收端 A") && text.includes("owned.test") &&
          ["本机照常续签", "本機照常續簽", "Local renewal continues"].some(x => text.includes(x));
      })()`),
      "exact receiver and local renewal remains enabled",
    );
    await until(
      () => evalInPage(click("#frontend-pair-renewal-apply")),
      "confirm remote-only revocation",
    );
    await until(
      () =>
        evalInPage(`(() => {
        const text = document.querySelector("#frontend-pair-handoff-state")?.textContent ?? "";
        return ["同步已撤销", "同步已撤銷", "Sync revoked"].some(x => text.includes(x));
      })()`),
      "revocation confirmed",
    );
    console.log(
      "Chromium confirmed remote-only withdrawal for the bound Happy receiver.",
    );
  } else if (
    handoff === "live" ||
    handoff === "unconfirmed" ||
    handoff === "predecessor-unconfirmed" ||
    handoff === "revoked"
  ) {
    await until(
      () => evalInPage(click("#frontend-tls-refresh")),
      "explicit status refresh",
    );
    const local = ["已换证", "已換證", "Certificate renewed"];
    const remote =
      handoff === "live"
        ? ["新证书已生效", "新憑證已生效", "New certificate live"]
        : handoff === "predecessor-unconfirmed"
          ? ["前一轮未确认", "前一輪未確認", "Previous renewal unconfirmed"]
          : handoff === "revoked"
            ? ["同步已撤销", "同步已撤銷", "Sync revoked"]
            : [
                "远端生效未确认",
                "遠端生效未確認",
                "Remote activation unconfirmed",
              ];
    await until(
      async () => {
        const localRenewed = await evalInPage(testStatus(local));
        const remoteStatus = await evalInPage(
          'document.querySelector("#frontend-pair-handoff-state")?.textContent || ""',
        );
        return (
          localRenewed &&
          remoteStatus.includes("接收端 A") &&
          remoteStatus.includes("owned.test") &&
          remote.some((label) => remoteStatus.includes(label))
        );
      },
      "separate live local and " + handoff + " remote status after refresh",
    );
    console.log(
      "Chromium verified renewed source with separate remote result:",
      handoff,
    );
  } else {
    await until(
      () => evalInPage(testStatus(["未授权", "Not authorized", "未授權"])),
      "paused status",
    );
    await until(
      () => evalInPage(click("#frontend-pair-renewal-action")),
      "authorization review",
    );
    if (handoff === "confirm" || handoff === "confirm-series") {
      await until(
        () =>
          evalInPage(`(() => {
        const text = document.querySelector("#frontend-pair-handoff-review")?.textContent ?? "";
        return text.includes("接收端 A") && text.includes("owned.test") &&
          ["不传输私钥", "不傳送私鑰", "不傳輸私鑰", "No private key"].some(x => text.includes(x)) &&
          (${handoff !== "confirm-series"} || ["两轮", "兩輪", "next two"].some(x => text.includes(x)));
      })()`),
        "explicit exact-recipient and public-chain-only review",
      );
    }
    if (mappingDirectory) {
      await until(
        () =>
          evalInPage(
            `document.querySelector("#frontend-pair-mapping-review")?.textContent.includes(${JSON.stringify(mappingDirectory)})`,
          ),
        "explicit review of the exact certificate and key output directory",
      );
    }
    await until(
      () => evalInPage(click("#frontend-pair-renewal-apply")),
      "confirm authorization",
    );
    await until(
      () =>
        evalInPage(testStatus(["等待续签", "awaiting renewal", "等待續簽"])),
      "scheduled status",
    );
    if (handoff === "confirm" || handoff === "confirm-series") {
      console.log(
        "Chromium owner reviewed and confirmed public certificate-chain sync to the bound receiving Happy.",
      );
    } else if (mappingDirectory) {
      console.log(
        "Chromium owner confirmed two-site renewal plus the exact certificate and key sync directory.",
      );
    } else {
      await until(
        () => evalInPage(click("#frontend-pair-renewal-action")),
        "revocation review",
      );
      await until(
        () => evalInPage(click("#frontend-pair-renewal-apply")),
        "confirm revocation",
      );
      await until(
        () => evalInPage(testStatus(["未授权", "Not authorized", "未授權"])),
        "paused status after revocation",
      );
      console.log(
        "Chromium owner signed in, reviewed and authorized two-site renewal, then reviewed and revoked it; live UI status updated both times.",
      );
    }
  }
} finally {
  ws?.close();
  proc.kill("SIGTERM");
  await new Promise((done) => {
    if (proc.exitCode !== null || proc.signalCode !== null) done();
    else proc.once("exit", done);
  });
  await rm(data, { recursive: true, force: true });
}
