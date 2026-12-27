import { setTimeout as delay } from "node:timers/promises";

// Chromium can abort a loopback GET when a container interface changes.
// Its error page may then interrupt the next navigation. Retry only this
// initial page load, never a click, assertion, API call or passkey prompt.
export async function navigate(page, url) {
  let failure;
  for (const wait of [0, 100, 250, 500]) {
    if (wait) await delay(wait);
    let scriptInterrupted = false;
    const onFailure = request => {
      if (request.resourceType() === "script" && request.failure()?.errorText.includes("ERR_NETWORK_CHANGED")) {
        scriptInterrupted = true;
      }
    };
    page.on("requestfailed", onFailure);
    try {
      await page.goto(url);
      if (!scriptInterrupted) return;
      failure = new Error("ERR_NETWORK_CHANGED while loading a script");
    } catch (error) {
      const interrupted = failure && error.message.includes('another navigation to "chrome-error://chromewebdata/"');
      if (!error.message.includes("ERR_NETWORK_CHANGED") && !interrupted) throw error;
      failure = error;
    } finally {
      page.off("requestfailed", onFailure);
    }
  }
  throw failure;
}
