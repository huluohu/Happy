import assert from "node:assert/strict";
import test from "node:test";
import {
  localAIStopSuggestion,
  localAIIdleSuggestion,
  localAIIdleQuestion,
  localAIStopSuggestionQuestion,
} from "../src/local-ai-service-suggestion.ts";

test("one explicitly selected running service may receive a disable-only draft", () => {
  const target = "owned-forward";
  const validAnswer = '{"action":"suggest-disable","service":"owned-forward"}';
  const expected = {
    kind: "service.set-enabled",
    name: target,
    enabled: false,
  };
  assert.deepEqual(localAIStopSuggestion(validAnswer, target), expected);
  assert.deepEqual(
    localAIStopSuggestion(
      ' { "service":"owned-forward", "action":"suggest-disable" } ',
      target,
    ),
    expected,
  );
  assert.equal(localAIStopSuggestion(validAnswer, null), null);
  for (const text of [
    `Sorry. ${validAnswer}`,
    `${validAnswer}\n${validAnswer}`,
    '{"action":"suggest-disable","service":"different"}',
    '{"action":"suggest-enable","service":"owned-forward"}',
    '{"action":"suggest-disable","service":"owned-forward","port":22}',
    '{"action":"suggest-disable","service":"owned-forward","service":"owned-forward"}',
    '{"action":"suggest-disable","service":"owned-forward","enabled":false}',
    "\uFEFF" + validAnswer,
    "\ufeff" + validAnswer,
    " ".repeat(400) + validAnswer,
  ])
    assert.equal(localAIStopSuggestion(text, target), null, text);
  assert.match(
    localAIStopSuggestionQuestion("Advice?", target) ?? "",
    /suggest-disable/,
  );
  assert.equal(
    localAIStopSuggestionQuestion("Advice?", "different service"),
    null,
  );
});

test("only an exact, bounded TCP timeout reply with the opted-in name and baseline is a proposal", () => {
  const target = { name: "alpha", before: 17 };
  const row = {
    action: "suggest-tcp-idle",
    service: "alpha",
    before: 17,
    seconds: 123,
  };
  const exact = JSON.stringify(row);
  for (const seconds of [1, 123, 300])
    assert.deepEqual(
      localAIIdleSuggestion(JSON.stringify({ ...row, seconds }), target),
      { kind: "service.set-tcp-idle", name: "alpha", seconds },
    );
  assert.equal(localAIStopSuggestion(exact, target.name), null);
  assert.equal(
    localAIIdleQuestion("?", { ...target, name: "another service" }),
    null,
  );
  for (const raw of [
    ...[0, 301, 17, 1.5, "123", null, true].map((seconds) =>
      JSON.stringify({ ...row, seconds }),
    ),
    JSON.stringify({ ...row, service: "beta" }),
    JSON.stringify({ ...row, before: 60 }),
    JSON.stringify({ ...row, enabled: true }),
    JSON.stringify({ ...row, action: "suggest-disable" }),
    '{"action":"suggest-disable","service":"alpha"}',
    exact.replace("{", '{"seconds":45,'),
    "Answer: " + exact,
    " ".repeat(256) + exact,
    exact + exact,
  ])
    assert.equal(localAIIdleSuggestion(raw, target), null, raw);
});
