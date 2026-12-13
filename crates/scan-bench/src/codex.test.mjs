import assert from "node:assert/strict";
import test from "node:test";
import { callArgs, allowed, usage, verified, CODEX_ARGS } from "./codex.mjs";

test("codex_starts_with_no_shell_web_search_or_mcp_server", () => {
  const overrides = CODEX_ARGS.flatMap((arg, i) => CODEX_ARGS[i - 1] === "-c" ? [arg] : []);
  assert.deepEqual(overrides, ['web_search="disabled"', "mcp_servers={}"]);
  assert.ok(CODEX_ARGS.includes("shell_tool"));
});

test("only_the_requested_codex_provider_model_and_effort_can_start", () => {
  const good = {modelProvider: "openai", model: "gpt-6.3-astra", reasoningEffort: "low"};
  assert.equal(verified(good), true);
  for (const field of Object.keys(good)) assert.equal(verified({...good, [field]: "other"}), false);
});

const origin = "http://127.0.0.1:1234";
test("only_same_tab_and_origin_are_accepted", () => {
  const call = (tool, args) => callArgs({tool, args: JSON.stringify(args)}, 2, origin);
  assert.deepEqual(call("browser_snapshot", {tab: 2}), ["browser_snapshot", '{"tab":2}']);
  assert.equal(call("browser_snapshot", {tab: 3}), null);
  assert.equal(call("browser_navigate", {tab: 2, url: origin + ".invalid"}), null);
  assert.equal(call("browser_navigate", {tab: 2, url: origin + "/page"}).length, 2);
  assert.equal(call("bad; command", {tab: 2}), null);
  assert.equal(callArgs({tool: "browser_click", args: "bad"}, 2, origin), null);
});

test("the_app_must_allow_this_exact_call", () => {
  const reply = {type: "control_response", response: {subtype: "success", request_id: "a", response: {behavior: "allow"}}};
  assert.equal(allowed(reply, "a"), true);
  assert.equal(allowed(reply, "b"), false);
  reply.response.response.behavior = "deny";
  assert.equal(allowed(reply, "a"), false);
});

test("cached_input_is_included_once", () => {
  assert.deepEqual(usage({last: {inputTokens: 100, cachedInputTokens: 40, outputTokens: 7}, total: {totalTokens: 107}}, 0),
    {input_tokens: 60, cache_read_input_tokens: 40, output_tokens: 7});
});

test("duplicate_usage_notifications_do_not_spend_the_budget_twice", () => {
  const sample = {last: {inputTokens: 90, cachedInputTokens: 20, outputTokens: 10}, total: {totalTokens: 100}};
  assert.equal(usage(sample, 100), null);
  assert.equal(usage(sample, 0).input_tokens, 70);
});
