import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
test("FTP and Rclone textareas use the existing canonical resize-none owner", async (t) => {
  const style = readFileSync(
    new URL("../src/style.css", import.meta.url),
    "utf8",
  );
  assert.match(style, /textarea,\s*\.resize-none\s*\{\s*resize:\s*none;/);
  for (const [file, id] of [
    ["FTPManagement.vue", "ftp-cidrs"],
    ["RcloneManagement.vue", "rclone-exclude"],
  ])
    await t.test(file, () => {
      const source = readFileSync(
        new URL("../src/" + file, import.meta.url),
        "utf8",
      );
      const tag = source
        .match(/<textarea\b[^>]*>/g)
        ?.find((tag) => tag.includes('id="' + id + '"'));
      assert.ok(tag);
      assert.match(tag, /class="[^"]*\bresize-none\b/);
      assert.ok(
        !/resize:\s*vertical/.test(source),
        "scoped rule must not override canonical resize:none",
      );
    });
});
