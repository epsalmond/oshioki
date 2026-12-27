import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { navigate } from "./e2e/navigate.mjs";

const page = new EventEmitter();
const url = "https://sudo.test/setup";
const attempts = [
  new Error("page.goto: net::ERR_NETWORK_CHANGED"),
  new Error('page.goto: Navigation interrupted by another navigation to "chrome-error://chromewebdata/"'),
  "script failure",
  "loaded",
];
page.goto = async target => {
  assert.equal(target, url);
  const next = attempts.shift();
  if (next instanceof Error) throw next;
  if (next === "script failure") {
    // A document load can succeed even though its script never arrived.
    page.emit("requestfailed", {
      resourceType: () => "script",
      failure: () => ({ errorText: "net::ERR_NETWORK_CHANGED" }),
    });
  } else assert.equal(next, "loaded");
};
await navigate(page, url);
assert.equal(attempts.length, 0);
assert.equal(page.listenerCount("requestfailed"), 0);

// Never turn a different failure into a successful retry.
for (const message of ["net::ERR_CERT_INVALID", 'another navigation to "chrome-error://chromewebdata/"']) {
  let count = 0;
  page.goto = async () => { count++; throw new Error(message); };
  await assert.rejects(navigate(page, url), { message });
  assert.equal(count, 1);
  assert.equal(page.listenerCount("requestfailed"), 0);
}
