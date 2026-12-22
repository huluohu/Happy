import test from "node:test";
import assert from "node:assert/strict";
import {
  firstRunError,
  firstRunPayload,
  normalizeTicket,
} from "../src/first-run-model.ts";
import { locales } from "../src/preferences.ts";

const ticket = "AAAAAAAA-AAAAAAAA-AAAAAAAA-AAAAAAAA";
const plainTicket = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const valid = {
  ticket,
  username: "alice",
  displayName: "Alice",
  password: "violet lantern river stone",
  confirm: "violet lantern river stone",
};

test("first-run payload normalizes the ticket and keeps the other fields", () => {
  assert.equal(
    normalizeTicket("  aaaa-aaaa-aaaa-AAAA aaaa-aaaa-aaaa-aaaa  "),
    plainTicket,
  );
  assert.deepEqual(firstRunPayload(valid), { ...valid, ticket: plainTicket });
  const typed = firstRunPayload({
    ...valid,
    ticket: ticket.toLowerCase().replaceAll("-", ""),
  });
  assert.equal(typed.ticket, plainTicket);
  assert.equal(typed.password, valid.password);
});

test("first-run payload rejects invalid input before any request", () => {
  for (const patch of [
    { ticket: "" },
    { ticket: "short" },
    { ticket: plainTicket.replaceAll("A", "1") },
    { ticket: plainTicket + "A" },
    { username: "" },
    { username: "ab" },
    { username: "Alice" },
    { username: "alice smith" },
    { username: "a".repeat(49) },
    { displayName: "" },
    { displayName: "   " },
    { displayName: "名".repeat(81) },
    { password: "short", confirm: "short" },
    { password: "字".repeat(14), confirm: "字".repeat(14) },
    { password: "a".repeat(129), confirm: "a".repeat(129) },
    { confirm: "violet lantern river stoner" },
    { password: "", confirm: "" },
  ]) {
    assert.throws(
      () => firstRunPayload({ ...valid, ...patch }),
      /^Error: invalid_input$/,
    );
  }
  assert.deepEqual(
    firstRunPayload({
      ...valid,
      username: "a-b_9",
      displayName: "名".repeat(80),
      password: "字".repeat(15),
      confirm: "字".repeat(15),
    }).username,
    "a-b_9",
  );
});

test("every first-run failure has text in all six product locales", () => {
  for (const code of [
    "first_run_ticket_invalid",
    "invalid_input",
    "password_blocked",
    "password_invalid",
    "rate_limited",
    "folders_enrollment_unavailable",
    "identity_invalid",
    "first_run_unavailable",
    "first_run_complete",
    "unauthorized",
  ]) {
    for (const locale of locales) {
      const text = firstRunError(code, locale);
      assert.ok(text.length > 0, code + " " + locale);
      assert.notEqual(text, code, code + " " + locale);
    }
    assert.notEqual(firstRunError(code, "en"), firstRunError(code, "zh-Hans"));
  }
  for (const locale of locales) {
    assert.match(
      firstRunError("never_listed_code", locale),
      /never_listed_code/,
    );
  }
});
