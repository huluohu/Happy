import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import assert from "node:assert/strict";
import test from "node:test";
const source = readFileSync(
  new URL(
    "../../internal/server/regional_assets/workspace.js",
    import.meta.url,
  ),
  "utf8",
);
const callback = "http://127.0.0.1:21103/registered/baidu";
const open = "https://pan.baidu.com/union/oauth/authorize";
const params = new URLSearchParams({
  authorization_type: "directory",
  response_type: "code",
  scope: "basic,netdisk",
  client_id: "synthetic",
  redirect_uri: callback,
  state: "A".repeat(43),
});
test("approved loopback redirect is the sole external OAuth link for this review", () => {
  const block = source.match(
    /function baiduReviewedAuthorize\([^]*?\n {2}\}/,
  )?.[0];
  assert.ok(block, "missing exact callback review validation");
  const validate = runInNewContext(block + "\nbaiduReviewedAuthorize", { URL });
  assert.equal(validate(open + "?" + params, callback), open + "?" + params);
  for (const bad of [
    open + "?" + params + "&redirect_uri=" + encodeURIComponent(callback),
    (open + "?" + params).replace(
      encodeURIComponent(callback),
      encodeURIComponent(callback + "/other"),
    ),
    (open + "?" + params).replace("pan.baidu.com", "foreign.invalid"),
    open + "?" + params + "&extra=1",
  ])
    assert.equal(validate(bad, callback), null, bad);
  assert.equal(validate(open + "?" + params, callback + "?unexpected=1"), null);
});
