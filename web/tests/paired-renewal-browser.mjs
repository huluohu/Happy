// Native loopback end-to-end witness. All credentials belong to its synthetic seed.
import { Buffer } from "node:buffer";
import { spawn } from "node:child_process";
import console from "node:console";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { connect, createServer } from "node:net";
import { join } from "node:path";
import process from "node:process";
import { setTimeout as sleep } from "node:timers/promises";
import { URL } from "node:url";

const [binary, url, temp, mappingDirectory, handoff] = process.argv.slice(2);
const managed = handoff?.startsWith("managed-");
const senderMode = handoff?.startsWith("sender-");
const allowedURL = managed
  ? /^https:\/\/owned\.test:\d+$/.test(url)
  : /^http:\/\/127\.0\.0\.1:\d+$/.test(url);
if (!binary || !allowedURL || !temp) {
  throw new Error(
    "only the native loopback qualification fixture is supported",
  );
}
const managedInput =
  managed || senderMode
    ? JSON.parse(await readFile(mappingDirectory, "utf8"))
    : null;
if (managed && !/^[A-Za-z0-9+/]{43}=$/.test(managedInput.serverSPKI)) {
  throw new Error("missing exact owned listener pin");
}
// The owned harness sends HTTPS to a synthetic hostname unavailable to DNS.
// A one-target loopback CONNECT tunnel routes bytes without terminating TLS.
const socks = new Set();
const tunnel = managed
  ? createServer((down) => {
      socks.add(down);
      down.on("error", () => down.destroy());
      down.on("close", () => socks.delete(down));
      let first = Buffer.alloc(0);
      function read(chunk) {
        first = Buffer.concat([first, chunk]);
        if (first.length > 4096) {
          down.destroy();
          return;
        }
        const end = first.indexOf("\r\n\r\n");
        if (end < 0) return;
        down.removeListener("data", read);
        const target = new URL(url);
        const line = first.subarray(0, end).toString("ascii").split("\r\n")[0];
        if (line !== `CONNECT ${target.host} HTTP/1.1`) {
          down.destroy();
          return;
        }
        const up = connect(Number(target.port), "127.0.0.1");
        socks.add(up);
        up.on("error", () => down.destroy());
        up.on("close", () => socks.delete(up));
        down.on("close", () => up.destroy());
        up.once("connect", () => {
          down.write("HTTP/1.1 200 Connection Established\r\n\r\n");
          if (first.length > end + 4) up.write(first.subarray(end + 4));
          down.pipe(up).pipe(down);
        });
      }
      down.on("data", read);
    })
  : null;
if (tunnel)
  await new Promise((resolve) => tunnel.listen(0, "127.0.0.1", resolve));
const data = await mkdtemp(join(temp, "chromium-"));
const proc = spawn(
  binary,
  [
    "--no-sandbox",
    "--no-first-run",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    "--remote-debugging-address=127.0.0.1",
    "--remote-debugging-port=0",
    `--user-data-dir=${data}`,
    ...(managed
      ? [
          `--proxy-server=http://127.0.0.1:${tunnel.address().port}`,
          "--proxy-bypass-list=<-loopback>",
          `--ignore-certificate-errors-spki-list=${managedInput.serverSPKI}`,
        ]
      : ["--no-proxy-server"]),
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
      await globalThis.fetch("http://127.0.0.1:" + port + "/json/list")
    ).json();
    return list.find((page) => page.type === "page" && page.url.startsWith(url))
      ?.webSocketDebuggerUrl;
  }, "Happy's actual tab");
  ws = new globalThis.WebSocket(address);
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
  try {
    await until(
      () => evalInPage(input("#login-username", "fixture-owner")),
      "owner login name",
    );
  } catch (e) {
    const info = await evalInPage(
      "({title:document.title,scheme:location.protocol,inputs:[...document.querySelectorAll('input')].map(i=>i.id),sample:document.body?.innerText.slice(0,260)})",
    );
    const next = ++id;
    const reply = new Promise((resolve) => pending.set(next, resolve));
    ws.send(
      JSON.stringify({ id: next, method: "Page.navigate", params: { url } }),
    );
    const diagnostic = await reply;
    console.error(
      "Owned login surface:",
      JSON.stringify(info),
      diagnostic.result?.errorText ?? "",
    );

    throw e;
  }
  await until(
    () =>
      evalInPage(
        input(
          "#login-password",
          managed
            ? "disposable local certificate renewal witness"
            : "synthetic local native frontend fixture password",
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
  if (senderMode) {
    if (handoff === "sender-generate" || handoff === "sender-rotate") {
      await until(
        () =>
          evalInPage(
            click(
              handoff === "sender-rotate"
                ? "#tls-sender-rotate"
                : "#tls-sender-generate",
            ),
          ),
        "create sender identity",
      );
      await until(
        () => evalInPage(click("#tls-sender-export")),
        "display only public sender certificates",
      );
      const publicPair = await until(
        () =>
          evalInPage(`(() => {
        const ca=document.querySelector("#tls-sender-ca")?.value;
        const cert=document.querySelector("#tls-sender-cert")?.value;
        return ca && cert && {ca,cert};
      })()`),
        "public transport material",
      );
      if (JSON.stringify(publicPair).includes("PRIVATE KEY"))
        throw new Error("sender exported a private key");
      await writeFile(managedInput.output, JSON.stringify(publicPair), {
        mode: 0o600,
      });
      console.log(
        "Chromium created the actual sender identity and displayed only public certificates.",
      );
    } else {
      await until(
        () =>
          evalInPage(input("#tls-sender-invitation", managedInput.invitation)),
        "import receiver pairing details",
      );
      await until(
        () => evalInPage(click("#tls-sender-preview")),
        "sender reviews the intended receiver",
      );
      await until(
        () =>
          evalInPage(
            `(() => {
              const review = document.querySelector("#tls-sender-review")?.textContent ?? "";
              return review.includes(${JSON.stringify(managedInput.peer)}) && review.includes(${JSON.stringify(managedInput.previousLeaf ?? "")});
            })()`,
          ),
        "exact receiver identity fingerprint",
      );
      await until(
        () => evalInPage(click("#tls-sender-pair")),
        "confirm pinned receiver pairing",
      );
      await until(
        () => evalInPage('!!document.querySelector("#tls-sender-paired")'),
        "paired in Happy",
      );
      console.log(
        "Chromium paired the receiver after reviewing the exact transport fingerprint.",
      );
    }
  } else if (managed) {
    const state = (words) =>
      evalInPage(`(() => {
      const text=document.querySelector("#tls-managed-receiver-status")?.textContent ?? "";
      return ${JSON.stringify(words)}.some(x=>text.includes(x));
    })()`);
    if (handoff === "managed-enable") {
      await until(
        () => state(["未开启", "未啟用", "Off", "已撤销", "已撤銷", "Revoked"]),
        "inactive receiver",
      );
      for (const [id, property] of [
        ["endpoint", "endpoint"],
        ["label", "label"],
        ["sender-ca", "senderCA"],
        ["sender-cert", "senderCertificate"],
      ]) {
        await until(
          () =>
            evalInPage(input("#tls-receiver-" + id, managedInput[property])),
          id,
        );
      }
      await until(
        () => evalInPage(click("#tls-receiver-preview")),
        "review preparation",
      );
      await until(
        () =>
          evalInPage(
            `document.querySelector("#tls-managed-receiver")?.textContent.includes(${JSON.stringify(managedInput.senderFingerprint)}) && document.querySelector("#tls-managed-receiver")?.textContent.includes(${JSON.stringify(managedInput.previousLeaf)}) && !!document.querySelector("#tls-receiver-review")`,
          ),
        "exact sender and live certificate review",
      );
      const reachable = await new Promise((resolve) => {
        const c = connect(
          Number(new URL(managedInput.endpoint).port),
          "127.0.0.1",
        );
        c.once("connect", () => {
          c.destroy();
          resolve(true);
        });
        c.once("error", () => resolve(false));
        c.setTimeout(500, () => {
          c.destroy();
          resolve(false);
        });
      });
      if (reachable) throw new Error("receiver listened before confirmation");
      await until(
        () => evalInPage(click("#tls-receiver-approve")),
        "owner confirms receiver",
      );
      await until(() => state(["正在接收", "Listening"]), "receiver listening");
      await until(
        () => evalInPage(click("#tls-receiver-export")),
        "explicit export of pairing details",
      );
      const invitation = await until(
        () =>
          evalInPage(
            'document.querySelector("#tls-receiver-invitation")?.value || ""',
          ),
        "pairing details",
      );
      if (invitation.includes("PRIVATE KEY"))
        throw new Error("invitation contains a private key");
      await writeFile(managedInput.output, invitation, { mode: 0o600 });
      console.log(
        "Chromium confirmed exact receiver review and exported a key-free invitation.",
      );
    } else if (handoff === "managed-revoke") {
      await until(
        () => evalInPage(click("#tls-receiver-revoke")),
        "receiver revoke review",
      );
      await until(
        () => evalInPage(click("#tls-receiver-revoke-approve")),
        "receiver revoke confirmation",
      );
      await until(
        () => state(["已撤销", "已撤銷", "Revoked"]),
        "revocation visible",
      );
      console.log("Chromium withdrew receiver authorization.");
    }
  } else if (handoff === "revoke") {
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
  for (const socket of socks) socket.destroy();
  tunnel?.close();
  await new Promise((done) => {
    if (proc.exitCode !== null || proc.signalCode !== null) done();
    else proc.once("exit", done);
  });
  await rm(data, { recursive: true, force: true });
}
