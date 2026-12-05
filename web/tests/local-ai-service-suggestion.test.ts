import assert from "node:assert/strict";
import test from "node:test";
import {
  localAIStopSuggestion,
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
