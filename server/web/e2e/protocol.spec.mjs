import { expect, test } from "@playwright/test";
import { connect } from "@nats-io/transport-node";
import sodium from "libsodium-wrappers";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import https from "node:https";
import { join } from "node:path";
import { URL } from "node:url";
import { startTlsProxy } from "../../../scripts/e2e-tls-proxy.mjs";
import { navigate } from "./navigate.mjs";

const direct = process.env.OSHIOKI_TAILSCALE_FIXTURE === "1";
const hookBinary = direct ? process.env.OSHIOKI_REQUESTER_HOOK :
  process.env.OSHIOKI_HOOK ?? "/work/target/release/oshioki";
const hookConfigDir = process.env.OSHIOKI_TEST_CONFIG_DIR;
const origin = process.env.OSHIOKI_ORIGIN ?? "https://sudo.test";
const natsOptions = {
  servers: process.env.NATS_URL ?? "nats://nats:4222",
  user: process.env.NATS_USER ?? "oshioki",
  pass: process.env.NATS_PASS ?? "test-only",
};
let proxy;
const activeHooks = new Set();
const activeConnections = new Set();
const enrolledFingerprints = new Set();

// The same proxy the rest of the E2E runs as a standalone process.
test.beforeAll(async () => {
  if (!direct) proxy = await startTlsProxy();
});

test.afterAll(async () => {
  if (proxy) await new Promise((resolve) => proxy.close(resolve));
});

test.afterEach(async () => {
  const running = [...activeHooks];
  for (const processHandle of running) {
    if (processHandle.child.exitCode === null) processHandle.child.kill("SIGTERM");
  }
  await Promise.allSettled(running.map((processHandle) => processHandle.exited));

  const connections = [...activeConnections];
  activeConnections.clear();
  await Promise.allSettled(connections.map((connection) => connection.drain()));

  const failures = [];
  const fingerprints = [...enrolledFingerprints];
  for (const fingerprint of fingerprints) {
    const revocation = hook(["revoke", fingerprint]);
    const result = await revocation.exited;
    if (result.code === 0) enrolledFingerprints.delete(fingerprint);
    else failures.push(`${fingerprint}: ${result.stderr}`);
  }
  expect(failures).toEqual([]);
});

// Since 0.6.1 enrollment asks for the device's fingerprint. Ask the binary, so
// that a previous release is enrolled the way that release expects.
function confirmsFingerprint(binary) {
  return spawnSync(binary, ["enroll", "--help"], { encoding: "utf8" }).stdout.includes("--expect-fingerprint");
}

function hook(args, binary = hookBinary, input = false) {
  const confirm = args[0] === "enroll" && confirmsFingerprint(binary);
  const child = spawn(binary, confirm ? [...args, "--expect-fingerprint", "-"] : args, {
    env: hookConfigDir
      ? { ...process.env, OSHIOKI_CONFIG_DIR: hookConfigDir }
      : process.env,
    stdio: [confirm || input ? "pipe" : "ignore", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  child.stdout.on("data", (chunk) => { stdout += chunk; });
  child.stderr.on("data", (chunk) => { stderr += chunk; });
  const exited = new Promise((resolve, reject) => {
    child.once("error", reject);
    child.once("exit", (code, signal) => resolve({ code, signal, stdout, stderr }));
  });
  const processHandle = {
    child,
    exited,
    output: () => `${stdout}\n${stderr}`,
  };
  activeHooks.add(processHandle);
  exited.then(
    () => activeHooks.delete(processHandle),
    () => activeHooks.delete(processHandle),
  );
  return processHandle;
}

async function waitForMatch(processHandle, pattern, timeoutMs = 15_000) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    const match = processHandle.output().match(pattern);
    if (match) return match;
    if (processHandle.child.exitCode !== null) {
      throw new Error(`hook exited before output matched ${pattern}: ${processHandle.output()}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  processHandle.child.kill("SIGTERM");
  throw new Error(`timed out waiting for hook output ${pattern}: ${processHandle.output()}`);
}

async function virtualProfile(browser, consoleErrors, { consoleLocations = false, transport = "internal" } = {}) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  page.on("console", (message) => {
    if (message.type() === "error") consoleErrors.push(consoleLocations
      ? { text: message.text(), url: message.location().url } : message.text());
  });
  page.on("pageerror", (error) => consoleErrors.push(error.message));
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      ctap2Version: "ctap2_1",
      transport,
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return { context, page, cdp, authenticatorId };
}

async function enrolledDevice(page, fingerprint = null) {
  return page.evaluate(async fingerprint => {
    const database = await new Promise((resolve, reject) => {
      const request = indexedDB.open("oshioki", 2);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    const devices = await new Promise((resolve, reject) => {
      const request = database.transaction("devices").objectStore("devices").getAll();
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    database.close();
    return fingerprint ? devices.find(device => device.fingerprint === fingerprint) : devices.at(0);
  }, fingerprint);
}

async function enrollmentUrl(processHandle) {
  const match = await waitForMatch(processHandle, /https:\/\/(?:sudo\.test|node\.example\.ts\.net)(?::[0-9]+)?\/enroll\/[0-9a-f-]+#[A-Za-z0-9_-]+/);
  expect(new URL(match[0]).origin).toBe(origin);
  return match[0];
}

async function deviceFingerprint(page) {
  const full = page.locator("#full-value");
  await expect(full).toHaveText(/^[a-zA-Z0-9_-]{22}$/);
  const fingerprint = await full.textContent();
  await expect(page.locator("#fingerprint")).toHaveText(fingerprint.slice(0, 12).match(/.{4}/g).join(" "));
  return fingerprint;
}

async function confirmFingerprint(page, processHandle) {
  // Compatibility tests also exercise an older host and page.
  if (!processHandle.child.stdin) return;
  const fingerprint = await deviceFingerprint(page);
  await waitForMatch(processHandle, /Device kind: webauthn .*not independently verified/);
  expect(processHandle.output()).not.toContain(fingerprint.slice(0, 12));
  processHandle.child.stdin.end(fingerprint + "\n");
  const host = await waitForMatch(processHandle, /Fingerprint: ([A-Za-z0-9_-]{22})/);
  expect(host[1]).toBe(fingerprint);
}

async function completeEnrollment(profile, processHandle, url) {
  await navigate(profile.page, url);
  await expect(profile.page).not.toHaveURL(/#/);
  await profile.page.getByRole("button", { name: "Continue" }).click();
  await confirmFingerprint(profile.page, processHandle);
  await expect(profile.page.locator("#status")).toContainText("Enrolled as");
  const result = await processHandle.exited;
  const fingerprint = (await profile.page.locator("#status").textContent()).match(/^Enrolled as (\S+)\. Passkey/)[1];
  const device = await enrolledDevice(profile.page, fingerprint);
  if (device?.fingerprint) enrolledFingerprints.add(device.fingerprint);
  expect(result.code, result.stderr).toBe(0);
  expect(device).toBeTruthy();
  return device;
}

async function enroll(profile, binary = hookBinary) {
  const processHandle = hook(["enroll"], binary);
  return completeEnrollment(profile, processHandle, await enrollmentUrl(processHandle));
}

async function enrollAfterResume(profile) {
  const interrupted = hook(["enroll"]);
  const firstUrl = await enrollmentUrl(interrupted);
  const parsedUrl = new URL(firstUrl);
  const enrollmentId = parsedUrl.pathname.split("/").at(-1);
  expect(hookConfigDir).toBeTruthy();
  const statePath = join(hookConfigDir, "enrollments", `${enrollmentId}.json`);
  interrupted.child.kill("SIGTERM");
  const interruptedResult = await interrupted.exited;
  expect(interruptedResult.signal).toBe("SIGTERM");
  expect(existsSync(statePath)).toBe(true);
  const persisted = JSON.parse(readFileSync(statePath, "utf8"));
  expect(persisted.secret).toBe(parsedUrl.hash.slice(1));
  expect(statSync(statePath).mode & 0o777).toBe(0o600);

  const resumed = hook(["enroll", "--resume", enrollmentId]);
  const resumedUrl = await enrollmentUrl(resumed);
  expect(resumedUrl).toBe(firstUrl);
  const device = await completeEnrollment(profile, resumed, resumedUrl);
  expect(existsSync(statePath)).toBe(false);
  return device;
}

async function pendingRequest(binary = hookBinary) {
  const connection = await connect(natsOptions);
  let resolveMessage;
  let rejectMessage;
  const message = new Promise((resolve, reject) => {
    resolveMessage = resolve;
    rejectMessage = reject;
  });
  const subscription = connection.subscribe("oshioki.request.>", {
    max: 1,
    callback: (error, value) => {
      if (error) rejectMessage(error);
      else resolveMessage(JSON.parse(new TextDecoder().decode(value.data)));
    },
  });
  await connection.flush();
  const processHandle = hook(["test"], binary);
  const timeout = new Promise((_, reject) => {
    setTimeout(() => reject(new Error("timed out waiting for sudo request")), 15_000);
  });
  const envelope = await Promise.race([message, timeout]);
  subscription.unsubscribe();
  await connection.drain();
  activeConnections.delete(connection);
  return { envelope, processHandle };
}

async function apiRequest(requestId, token) {
  return new Promise((resolve, reject) => {
    const request = https.request({
      hostname: "127.0.0.1",
      port: Number(process.env.OSHIOKI_HTTPS_PORT ?? "443"),
      path: `/api/v1/requests/${requestId}`,
      method: "GET",
      servername: "sudo.test",
      rejectUnauthorized: false,
      headers: {
        host: new URL(origin).host,
        authorization: `Bearer ${token}`,
      },
    }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.once("end", () => {
        const payload = Buffer.concat(chunks).toString("utf8");
        let body = null;
        if (payload) {
          try { body = JSON.parse(payload); } catch { body = payload; }
        }
        resolve({
          status: response.statusCode,
          body,
        });
      });
    });
    request.once("error", reject);
    request.end();
  });
}

async function requestStatus(requestId, token) {
  return (await apiRequest(requestId, token)).status;
}

async function waitForRouted(page, requestId, token) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const status = await page.evaluate(async ({ id, apiToken }) => {
      const response = await fetch(`/api/v1/requests/${id}`, {
        headers: { authorization: `Bearer ${apiToken}` },
      });
      return response.status;
    }, { id: requestId, apiToken: token });
    if (status === 200) return;
    expect(status).toBe(404);
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error(`request ${requestId} was not routed`);
}

async function requestWith(profile, device, action, { binary = hookBinary, beforeApprove = async () => {} } = {}) {
  const { envelope, processHandle } = await pendingRequest(binary);
  await navigate(profile.page, `${origin}/healthz`);
  await waitForRouted(profile.page, envelope.request_id, device.apiToken);
  await navigate(profile.page, `${origin}/r/${envelope.request_id}`);
  await expect(profile.page.locator("#request")).toBeVisible();
  await expect(profile.page.locator("#actions")).toBeVisible();
  // `oshioki test` builds a request that targets root, and the page names the
  // target rather than leaving sudo's default implicit.
  await expect(profile.page.locator("#runas")).toHaveText("UID 0 · root on Unix · SYSTEM on Windows");
  await expect(profile.page.locator("#command")).toHaveText("/usr/bin/true");
  await expect(profile.page.locator("#argv")).toHaveText("/usr/bin/true");

  const owned = await profile.page.evaluate(async ({ requestId, token }) => {
    const response = await fetch(`/api/v1/requests/${requestId}`, {
      headers: { authorization: `Bearer ${token}` },
    });
    return { status: response.status, body: response.ok ? await response.json() : null };
  }, { requestId: envelope.request_id, token: device.apiToken });
  expect(owned.status).toBe(200);
  expect(owned.body.sealed.device_fingerprint).toBe(device.fingerprint);

  const wrongTokenStatus = await requestStatus(envelope.request_id, "x".repeat(32));
  expect(wrongTokenStatus).toBe(401);

  await beforeApprove(envelope);
  await profile.page.getByRole("button", { name: action === "approve" ? "Approve" : "Deny" }).click();
  await expect(profile.page.locator("#status")).toContainText(action === "approve" ? "Approval sent" : "Denied");
  const result = await processHandle.exited;
  if (action === "approve") {
    expect(result.code, result.stderr).toBe(0);
  } else {
    expect(result.code).not.toBe(0);
    expect(result.stderr).toContain("browser denial is unsigned; approval unavailable");
  }
  return { envelope, result };
}

async function oneMessage(connection, subject) {
  let resolveMessage;
  let rejectMessage;
  const message = new Promise((resolve, reject) => {
    resolveMessage = resolve;
    rejectMessage = reject;
  });
  const subscription = connection.subscribe(subject, {
    max: 1,
    callback: (error, value) => error ? rejectMessage(error) : resolveMessage(value.data),
  });
  return { subscription, message };
}

async function testNatsConnection() {
  const connection = await connect(natsOptions);
  activeConnections.add(connection);
  return connection;
}

function b64url(value) {
  return Buffer.from(value).toString("base64url");
}

function unb64url(value) {
  return Buffer.from(value, "base64url");
}

async function toolRequestEnvelope(requestId, device, publicDevice) {
  await sodium.ready;
  const issuedAt = Math.floor(Date.now() / 1000);
  const input = {
    command: "printf '<img src=x onerror=alert(1)>'",
    description: "mv אב גד \u202eexact\u202c text\\u202e",
    output: "one\ntwo\\u{202e}",
    large_value: Number("9007199254740993"),
  };
  const nativeEvent = {
    hook_event_name: "PermissionRequest",
    tool_name: "Bash",
    tool_input: input,
    cwd: "/tmp/שלום\u200b-project",
    session_id: "session-tool-1",
    agent_id: "agent-subtask-1",
    agent_type: "worker",
    permission_mode: "default",
  };
  const largeNumberToken = '"large_value":9007199254740992';
  const nativeEventJson = JSON.stringify(nativeEvent).replace(
    largeNumberToken,
    '"large_value":9007199254740993',
  );
  const request = {
    type: "tool_approval_request",
    version: 3,
    request_id: requestId,
    nonce: b64url(sodium.randombytes_buf(16)),
    harness: "claude",
    event: "PermissionRequest",
    tool_name: "Bash",
    tool_input: input,
    cwd: nativeEvent.cwd,
    native_event_json: nativeEventJson,
    context: {
      session_id: nativeEvent.session_id,
      agent_id: nativeEvent.agent_id,
      agent_type: nativeEvent.agent_type,
      permission_mode: nativeEvent.permission_mode,
    },
    description: input.description,
    issued_at: issuedAt,
    expires_at: issuedAt + 90,
  };
  const requestJson = JSON.stringify(request).replace(
    largeNumberToken,
    '"large_value":9007199254740993',
  );
  if (!nativeEventJson.includes('"large_value":9007199254740993')
      || !requestJson.includes('"large_value":9007199254740993')) {
    throw new Error("large-number test fixture lost its exact JSON token");
  }
  const raw = Buffer.from(requestJson);
  const ephemeral = sodium.crypto_box_keypair();
  const shared = sodium.crypto_scalarmult(ephemeral.privateKey, unb64url(publicDevice.box_public_key));
  const nonce = sodium.randombytes_buf(12);
  const ciphertext = sodium.crypto_aead_chacha20poly1305_ietf_encrypt(raw, null, null, nonce, shared);
  return {
    request,
    requestJson,
    envelope: {
      type: "tool_approval",
      version: 3,
      request_id: requestId,
      issued_at: request.issued_at,
      expires_at: request.expires_at,
      sealed: [{
        device_fingerprint: device.fingerprint,
        ephemeral_pub: b64url(ephemeral.publicKey),
        nonce: b64url(nonce),
        ciphertext: b64url(ciphertext),
      }],
    },
  };
}

async function exerciseToolDecision(profile, device, action) {
  const publicDevice = await profile.page.evaluate(async fingerprint => {
    const response = await fetch(`/api/v1/devices/${fingerprint}`);
    return response.ok ? await response.json() : null;
  }, device.fingerprint);
  expect(publicDevice).toBeTruthy();
  const connection = await testNatsConnection();
  const requestId = `tool-${crypto.randomUUID()}`;
  const delivery = await oneMessage(connection, `oshioki.tool.delivery.${requestId}`);
  const acknowledgement = await oneMessage(connection, `oshioki.tool.ack.${requestId}`);
  const verdict = await oneMessage(connection, `oshioki.tool.verdict.${requestId}`);
  await connection.flush();
  const { request, requestJson, envelope } = await toolRequestEnvelope(requestId, device, publicDevice);
  connection.publish("oshioki.tool.request", Buffer.from(JSON.stringify(envelope)));
  await connection.flush();
  const delivered = JSON.parse(Buffer.from(await delivery.message).toString("utf8"));
  expect(delivered).toEqual({ type: "tool_approval_delivery", version: 3, request_id: requestId });

  await navigate(profile.page, `${origin}/t/${requestId}`);
  await expect(profile.page.locator("#tool-input")).toContainText("<img src=x onerror=alert(1)>");
  await expect(profile.page.locator("#tool-input")).toContainText("agent-subtask-1");
  await expect(profile.page.locator("#tool-input")).toContainText("PermissionRequest");
  await expect(profile.page.locator("#description")).toHaveText("mv אב גד \\u{202e}exact\\u{202c} text\\u202e");
  await expect(profile.page.locator("#cwd")).toHaveText("/tmp/שלום\\u{200b}-project");
  const displayed = request.native_event_json
    .replaceAll("\u202e", "\\u{202e}").replaceAll("\u202c", "\\u{202c}").replaceAll("\u200b", "\\u{200b}");
  expect(await profile.page.locator("#tool-input").textContent()).toBe(displayed);
  for (const field of ["description", "cwd", "tool-input"]) {
    const value = profile.page.locator("#" + field + " > bdi");
    await expect(value).toHaveAttribute("dir", "ltr");
    await expect(value).toHaveCSS("direction", "ltr");
    await expect(value).toHaveCSS("unicode-bidi", "isolate");
  }
  for (const field of ["description", "tool-input"]) {
    const words = profile.page.locator("#" + field + " bdi > bdi");
    const positions = await words.evaluateAll(nodes => nodes
      .filter(node => ["אב", "גד"].includes(node.textContent))
      .map(node => node.getBoundingClientRect().toJSON()));
    expect(positions).toHaveLength(2);
    const [first, second] = positions;
    if (first.top === second.top) expect(first.left).toBeLessThan(second.left);
    else expect(first.top).toBeLessThan(second.top);
  }
  expect(request.native_event_json).toContain('"large_value":9007199254740993');
  expect(requestJson).toContain('"large_value":9007199254740993');
  // The header deliberately has an application icon. Tool-provided markup
  // must remain literal text everywhere else, including the description.
  await expect(profile.page.locator("img:not(header .brand > img)")).toHaveCount(0);
  await expect(profile.page.locator("header .brand > img")).toHaveAttribute("src", /^\/assets\/icon-192\.png/);
  await expect(profile.page.locator("#agent-context")).toBeVisible();
  const acknowledged = JSON.parse(Buffer.from(await acknowledgement.message).toString("utf8"));
  expect(acknowledged).toEqual({ type: "tool_approval_ack", version: 3, request_id: requestId });

  await profile.page.getByRole("button", { name: action === "approve" ? "Approve once" : "Deny" }).click();
  await expect(profile.page.locator("#status")).toContainText(action === "approve" ? "Approved once" : "Denied");
  const decision = JSON.parse(Buffer.from(await verdict.message).toString("utf8"));
  expect(decision.type).toBe(action === "approve" ? "tool_approval_approve_webauthn" : "tool_approval_deny_webauthn");
  const challenge = createHash("sha256").update("oshioki/tool-approval/" + action + "/v1\0")
    .update(requestJson).digest("base64url");
  expect(JSON.parse(unb64url(decision.client_data_json).toString()).challenge).toBe(challenge);
  expect(decision.version).toBe(3);
  expect(decision.request_id).toBe(requestId);
  expect(decision.device_fingerprint).toBe(device.fingerprint);
  expect(Buffer.from(decision.signature, "base64url").length).toBeGreaterThanOrEqual(8);
  expect(Object.keys(decision).sort()).toEqual([
    "authenticator_data", "client_data_json", "credential_id", "device_fingerprint", "request_id", "signature", "type", "version",
  ]);
  expect(request.native_event_json).toContain("agent_type");
  await connection.drain();
  activeConnections.delete(connection);
}

// The compatibility runner requires the prior release artifacts before selecting
// this lane. Ordinary browser runs retain their current-version selection.
if (process.env.OSHIOKI_COMPAT_CONTINUITY === "1") {
  const previousHook = process.env.OSHIOKI_COMPAT_PREV_HOOK;
  const previousApp = readFileSync(process.env.OSHIOKI_COMPAT_PREV_APP_JS, "utf8");
  const previousTag = process.env.OSHIOKI_COMPAT_PREV_TAG;
  if (!previousHook || !previousTag || !previousApp) throw new Error("missing required prior-release continuity artifacts");

  for (const failure of ["legacy push config", "push config 503", "hanging push initialization"]) {
    test(`sudo continuity: ${failure}`, async ({ browser }, testInfo) => {
      testInfo.annotations.push({ type: "previous-release", description: previousTag });
      const consoleErrors = [];
      const profile = await virtualProfile(browser, consoleErrors, { consoleLocations: true });
      try {
        const submissions = [], approvals = [], approvalResponses = [];
        let credentialCreations = 0, previousAssetLoads = 0, candidateAssetLoads = 0;
        await profile.context.exposeBinding("recordCredentialCreation", () => { credentialCreations++; });
        await profile.context.addInitScript(() => {
          const create = navigator.credentials.create.bind(navigator.credentials);
          navigator.credentials.create = async options => {
            await window.recordCredentialCreation();
            return create(options);
          };
        });
        profile.page.on("request", request => {
          if (request.method() === "POST" && /\/api\/v1\/enrollments\/[^/]+\/submission$/.test(request.url())) submissions.push(request.url());
          if (request.method() === "POST" && /\/api\/v1\/requests\/[^/]+\/approve$/.test(request.url())) {
            approvals.push({ url: request.url(), bearer: request.headers().authorization, body: request.postDataJSON() });
          }
        });
        profile.page.on("response", response => {
          if (response.url().endsWith("/approve")) approvalResponses.push(response.status());
          if (response.url() === `${origin}/assets/app.js` && new URL(profile.page.url()).pathname.startsWith("/r/")) candidateAssetLoads++;
        });
        const servePreviousApp = route => {
          previousAssetLoads++;
          return route.fulfill({ status: 200, contentType: "application/javascript", body: previousApp });
        };
        await profile.context.route(`${origin}/assets/app.js`, servePreviousApp);
        const saved = await enroll(profile, previousHook);
        expect(previousAssetLoads).toBe(1);
        expect(submissions).toHaveLength(1);
        expect(credentialCreations).toBe(1);
        expect(consoleErrors).toEqual([]);
        const { credentials: savedPasskeys } = await profile.cdp.send("WebAuthn.getCredentials", { authenticatorId: profile.authenticatorId });
        expect(savedPasskeys).toHaveLength(1);
        await profile.context.unroute(`${origin}/assets/app.js`, servePreviousApp);

        // Only platform push APIs and the push config endpoint are replaced.
        // The old hook, request routing/decryption, ack and signature stay real.
        await profile.context.addInitScript(({ hanging }) => {
          window.__continuityPush = { started: 0, settled: 0, notificationPrompts: 0 };
          Object.defineProperty(navigator, "serviceWorker", { configurable: true, value: {
            register: () => {
              window.__continuityPush.started++;
              if (hanging) return new Promise(() => {});
              window.__continuityPush.settled++;
              return Promise.resolve({ pushManager: { getSubscription: async () => null } });
            },
          } });
          Object.defineProperty(window, "PushManager", { configurable: true, value: function PushManager() {} });
          Object.defineProperty(window, "Notification", { configurable: true, value: {
            permission: "granted",
            requestPermission: async () => { window.__continuityPush.notificationPrompts++; throw new Error("unexpected notification prompt"); },
          } });
        }, { hanging: failure === "hanging push initialization" });
        const injections = [];
        await profile.context.route(`${origin}/api/v1/push/config`, route => {
          injections.push(new URL(route.request().frame().url()).pathname);
          if (failure === "push config 503") return route.fulfill({ status: 503, body: "push unavailable" });
          // A valid old-server response omits multi_enrollment. The hanging
          // case advertises capability so sync reaches the stalled worker.
          const config = { version: 1, enabled: true,
            vapid_public_key: "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU" };
          if (failure === "hanging push initialization") config.multi_enrollment = true;
          return route.fulfill({ status: 200, json: config });
        });
        const { envelope } = await requestWith(profile, saved, "approve", {
          binary: previousHook,
          beforeApprove: async envelope => {
            await expect.poll(() => injections).toEqual([`/r/${envelope.request_id}`]);
            expect(await profile.page.evaluate(() => __continuityPush.started)).toBe(1);
          },
        });
        expect(candidateAssetLoads).toBe(1);
        expect(previousAssetLoads).toBe(1);
        expect(approvals).toHaveLength(1);
        expect(approvalResponses).toEqual([202]);
        expect(approvals[0].url).toBe(`${origin}/api/v1/requests/${envelope.request_id}/approve`);
        expect(approvals[0].bearer).toBe(`Bearer ${saved.apiToken}`);
        expect(approvals[0].body.device_fingerprint).toBe(saved.fingerprint);
        expect(approvals[0].body.credential_id).toBe(saved.credentialId);
        // Use Chromium's fixture DNS mapping for this same-origin server read.
        const verdictResponse = await profile.page.evaluate(async requestId => {
          const response = await fetch(`/api/v1/requests/${requestId}/verdict`);
          return { status: response.status, body: await response.json() };
        }, envelope.request_id);
        expect(verdictResponse.status).toBe(200);
        expect(verdictResponse.body).toEqual({ action: "approve", ...approvals[0].body });
        expect(await enrolledDevice(profile.page, saved.fingerprint)).toEqual(saved);
        expect(await profile.page.evaluate(() => allDevices())).toEqual([saved]);
        const { credentials: currentPasskeys } = await profile.cdp.send("WebAuthn.getCredentials", { authenticatorId: profile.authenticatorId });
        // Assertion counters advance; the actual passkey and its private key
        // must be the same one created by the prior app.
        expect(currentPasskeys.map(({ signCount, ...credential }) => credential))
          .toEqual(savedPasskeys.map(({ signCount, ...credential }) => credential));
        expect(submissions).toHaveLength(1);
        expect(credentialCreations).toBe(1);
        expect(await profile.page.evaluate(() => __continuityPush.notificationPrompts)).toBe(0);
        if (failure === "hanging push initialization") {
          expect(await profile.page.evaluate(() => __continuityPush)).toEqual({ started: 1, settled: 0, notificationPrompts: 0 });
          expect(consoleErrors).toEqual([]);
        } else {
          const expectedError = failure === "legacy push config"
            ? "Error: The server needs an update for notifications across saved enrollments. Existing notification settings were preserved."
            : "Error: push configuration failed 503";
          await expect.poll(() => consoleErrors.some(error => typeof error === "object" && error.text.startsWith(expectedError))).toBe(true);
          for (const error of consoleErrors) {
            expect(typeof error).toBe("object"); // page exceptions are never expected
            if (error.text.startsWith(expectedError)) continue;
            expect(failure).toBe("push config 503");
            expect(error.url).toBe(`${origin}/api/v1/push/config`);
            expect(error.text).toMatch(/^Failed to load resource: the server responded with a status of 503(?: \(.*\))?$/);
          }
        }
      } finally {
        // Closing the context releases the deliberately unsettled promise.
        await profile.context.close();
      }
    });
  }
}

async function tapPush(page, lane, id, path, body) {
  await page.evaluate(async () => { await navigator.serviceWorker.ready; });
  // A first enrollment page can predate the service worker. Start from
  // the installed app so WindowClient.navigate is permitted in Chromium.
  await navigate(page, `${origin}/setup`);
  await page.waitForFunction(() => Boolean(navigator.serviceWorker.controller));
  const payload = { version: 1, lane, request_id: id };
  const worker = page.context().serviceWorkers().find(item => item.url().endsWith("/service-worker-tool-v1.js"));
  expect(worker).toBeTruthy();
  const notification = await worker.evaluate(async payload => {
    // Chromium won't synthesize a trusted OS tap. Capture the notification
    // and replace only the focus step. The installed worker navigates the
    // real client and the normal page still has to unlock a WebAuthn key.
    let shown;
    self.registration.showNotification = async (title, options) => { shown = { title, ...options }; };
    const dispatch = async event => {
      const work = [];
      event.waitUntil = promise => work.push(promise);
      self.dispatchEvent(event);
      await Promise.all(work);
    };
    await dispatch(new PushEvent("push", {
      data: JSON.stringify(payload),
    }));
    const click = new ExtendableEvent("notificationclick");
    click.notification = { ...shown, close() {} };
    const match = self.clients.matchAll.bind(self.clients);
    self.clients.matchAll = async options => (await match(options)).map(client => ({
      url: client.url,
      navigate: async url => await client.navigate(url) ? { focus: async () => {} } : null,
    }));
    await dispatch(click);
    return shown;
  }, payload);
  expect(notification.title).toBe("Oshioki");
  expect(notification.body).toBe(body);
  expect(notification.data).toEqual(payload);
  await expect(page).toHaveURL(`${origin}/${path}/${id}`);
}

test("a push opens a sealed request and a verified passkey completes it", async ({ browser }) => {
  const profile = await virtualProfile(browser, []);
  const { context, page } = profile;
  await context.grantPermissions(["notifications"], { origin });
  const device = await enroll(profile);
  const { envelope, processHandle } = await pendingRequest();
  await waitForMatch(processHandle, /Request delivered; waiting for approver/, 5_000);
  await waitForRouted(page, envelope.request_id, device.apiToken);
  await tapPush(page, "request", envelope.request_id, "r", "A sudo approval needs your attention.");
  await expect(page.locator("#argv")).toHaveText("/usr/bin/true");
  await page.locator("#approve").click();
  await expect(page.locator("#status")).toContainText("Approval sent");
  const result = await processHandle.exited;
  expect(result.code, result.stderr).toBe(0);
  await context.close();
});

test("inbox works without push and a roaming passkey can retry a cancelled approval", async ({ browser }) => {
  const profile = await virtualProfile(browser, [], { transport: "usb" });
  const { context, page } = profile;
  await page.addInitScript(() => {
    Object.defineProperty(window, "PushManager", { value: undefined });
    const get = navigator.credentials.get.bind(navigator.credentials);
    let cancel = location.pathname.startsWith("/r/");
    navigator.credentials.get = options => {
      if (!cancel) return get(options);
      cancel = false;
      return Promise.reject(new DOMException("cancelled", "NotAllowedError"));
    };
  });
  await enroll(profile);
  const { envelope, processHandle } = await pendingRequest();
  await waitForMatch(processHandle, /Request delivered; waiting for approver/, 5_000);
  await navigate(page, `${origin}/setup`);
  const link = page.locator("#pending a");
  await expect(link).toHaveCount(1);
  await expect(link).toHaveAttribute("href", `/r/${envelope.request_id}`);
  await expect(link).not.toContainText("/usr/bin/true");
  let approvals = 0;
  page.on("request", request => {
    if (request.method() === "POST" && request.url().endsWith("/approve")) approvals++;
  });
  await link.click();
  await page.locator("#approve").click();
  await expect(page.locator("#status")).toContainText("Passkey cancelled");
  expect(approvals).toBe(0);
  expect(processHandle.child.exitCode).toBeNull();
  await page.locator("#approve").click();
  await expect(page.locator("#status")).toContainText("Approval sent");
  expect(approvals).toBe(1);
  const result = await processHandle.exited;
  expect(result.code, result.stderr).toBe(0);
  await navigate(page, `${origin}/setup`);
  await expect(page.locator("#inbox-status")).toHaveText("No requests waiting.");
  await context.close();
});

test("inbox removes only a confirmed revoked enrollment and keeps keys on a generic rejection", async ({ browser }) => {
  const profile = await virtualProfile(browser, []);
  const { context, page } = profile;
  const [first, second] = [await enroll(profile), await enroll(profile)];
  const endpoint = url => url.origin === origin && url.pathname === "/api/v1/browser/pending";
  await page.route(endpoint, route => route.fulfill({
    status: 401, contentType: "application/json", body: JSON.stringify({ error: "request rejected" }),
  }));
  await navigate(page, `${origin}/setup`);
  await expect(page.locator("#inbox-status")).toContainText("could not be checked");
  for (const saved of [first, second]) {
    expect((await enrolledDevice(page, saved.fingerprint)).boxSecret).toBe(saved.boxSecret);
  }
  await page.unroute(endpoint);
  const removal = await hook(["revoke", first.fingerprint]).exited;
  expect(removal.code, removal.stderr).toBe(0);
  enrolledFingerprints.delete(first.fingerprint);
  await page.locator("#refresh").click();
  await expect(page.locator("#inbox-status")).toContainText("Removed a revoked enrollment");
  expect(await enrolledDevice(page, first.fingerprint)).toBeUndefined();
  expect((await enrolledDevice(page, second.fingerprint)).boxSecret).toBe(second.boxSecret);
  await requestWith(profile, second, "approve");
  await context.close();
});

if (direct) {
  async function pendingId(page, device, lane) {
    let requestId;
    await expect.poll(async () => {
      requestId = await page.evaluate(async ({ token, lane }) => {
        const response = await fetch("/api/v1/browser/pending", {
          headers: { authorization: `Bearer ${token}` },
        });
        return (await response.json()).requests?.find(item => item.lane === lane)?.request_id;
      }, { token: device.apiToken, lane });
      return requestId;
    }, { timeout: 12_000 }).toMatch(/^[0-9a-f-]{36}$/);
    return requestId;
  }

  if (process.env.OSHIOKI_PAM_SUDO) {
    test("direct Tailscale PAM requires a verified browser assertion to run sudo", async ({ browser }) => {
      const profile = await virtualProfile(browser, []);
      const { page } = profile;
      const invoke = binary => hook([], binary);
      const sudo = () => invoke(process.env.OSHIOKI_PAM_SUDO);
      const pamHook = process.env.OSHIOKI_PAM_HOOK;
      await profile.context.grantPermissions(["notifications"], { origin });
      const device = await enroll(profile, pamHook);
      enrolledFingerprints.delete(device.fingerprint); // This guest has its own registry.
      const requiresPassword = async () => {
        const result = await sudo().exited;
        expect(result.code, result.stderr).toBe(1);
        expect(result.stderr).toMatch(/password/i);
        expect(result.stdout.trim()).toBe("");
      };
      await requiresPassword();
      const install = await invoke(process.env.OSHIOKI_PAM_INSTALL).exited;
      expect(install.code, install.stderr).toBe(0);
      const pending = sudo();
      const id = await pendingId(page, device, "auth");
      await tapPush(page, "auth", id, "a", "Sudo authentication needs your attention.");
      await expect(page.locator("#principal")).toContainText("fixture");
      await expect(page.locator("#service")).toHaveText("sudo");
      await expect(page.locator("#invocation")).toContainText("/usr/bin/id");
      await page.locator("#authenticate").click();
      await expect(page.locator("#status")).toHaveText("Authentication sent.");
      const granted = await pending.exited;
      expect(granted.code, granted.stderr).toBe(0);
      expect(granted.stdout.trim()).toBe("0");
      const revoked = await hook(["revoke", device.fingerprint], pamHook).exited;
      expect(revoked.code, revoked.stderr).toBe(0);
      await requiresPassword();
      await profile.context.close();
    });
  }

  test("direct Tailscale tool profile signs a single Codex and Claude Code decision", async ({ browser }) => {
    const profile = await virtualProfile(browser, []);
    const { page } = profile;
    await profile.context.grantPermissions(["notifications"], { origin });
    const setup = hook([], process.env.OSHIOKI_TOOL_SETUP, true);
    await navigate(page, await enrollmentUrl(setup));
    await page.getByRole("button", { name: "Continue" }).click();
    const fingerprint = await deviceFingerprint(page);
    await waitForMatch(setup, /Fingerprint \(1\/3\):/);
    setup.child.stdin.end(fingerprint.slice(0, 12) + "\n");
    await expect(page.locator("#status")).toContainText("Enrolled as");
    const ready = await setup.exited;
    expect(ready.code, ready.stderr).toBe(0);
    const device = await enrolledDevice(page, fingerprint);
    const input = JSON.stringify({
      hook_event_name: "PermissionRequest", tool_name: "Bash", cwd: "/work",
      tool_input: { command: "git status", description: "Inspect worktree" },
    });
    for (const [harness, behavior] of [["codex", "allow"], ["claude", "deny"]]) {
      const request = hook(["approvals", "request", "--harness", harness], hookBinary, true);
      request.child.stdin.end(input);
      const requestId = await pendingId(page, device, "tool");
      if (behavior === "allow") {
        await tapPush(page, "tool", requestId, "t", "A tool permission request needs your attention.");
      } else {
        await navigate(page, `${origin}/t/${requestId}`);
      }
      await expect(page.locator("#tool-input")).toHaveText(input);
      await page.getByRole("button", { name: behavior === "allow" ? "Approve once" : "Deny" }).click();
      await expect(page.locator("#status")).toContainText(behavior === "allow" ? "Approved once" : "Denied");
      const result = await request.exited;
      expect(result.code, result.stderr).toBe(0);
      expect(result.stdout, result.stderr).not.toBe("");
      expect(JSON.parse(result.stdout).hookSpecificOutput.decision.behavior).toBe(behavior);
    }
    await profile.context.close();
  });

  test("direct Tailscale enrollment, node isolation, approve, deny, timeout and revoke", async ({ browser }) => {
    const profile = await virtualProfile(browser, []);
    const { page } = profile;
    const device = await enroll(profile);
    const inbox = () => page.evaluate(async token => {
      const response = await fetch("/api/v1/browser/pending", {
        headers: { authorization: `Bearer ${token}` },
      });
      return { status: response.status, ...await response.json() };
    }, device.apiToken);
    const other = await hook(["test"], process.env.OSHIOKI_OTHER_HOOK).exited;
    expect(other.code).not.toBe(0);
    expect(other.stderr).toContain("Tailscale did not authorize");
    expect((await inbox()).requests).toEqual([]);
    for (const action of ["approve", "deny", "expire"]) {
      const started = Date.now();
      const pending = hook(["test"]);
      await waitForMatch(pending, /Request delivered; waiting for approver/, 8_000);
      const { requests } = await inbox();
      expect(requests).toHaveLength(1);
      const [{ lane, request_id: id }] = requests;
      expect(lane).toBe("request");
      if (action !== "expire") {
        await navigate(page, `${origin}/r/${id}`);
        await expect(page.locator("#argv")).toHaveText("/usr/bin/true");
        await page.locator(`#${action}`).click();
        await expect(page.locator("#status")).toContainText(action === "approve" ? "Approval sent" : "Denied");
      }
      const result = await pending.exited;
      if (action === "approve") {
        expect(result.code, result.stderr).toBe(0);
      } else if (action === "deny") {
        expect(result.code).not.toBe(0);
        expect(result.stderr).toContain("browser denial is unsigned; approval unavailable");
      } else {
        expect(result.code).not.toBe(0);
        expect(result.stderr).toMatch(/expired|deadline|timed out/i);
        expect(Date.now() - started).toBeGreaterThan(80_000);
      }
      expect((await inbox()).requests).toEqual([]);
    }
    const revoked = await hook(["revoke", device.fingerprint]).exited;
    expect(revoked.code, revoked.stderr).toBe(0);
    enrolledFingerprints.delete(device.fingerprint);
    expect(await inbox()).toEqual({
      status: 410, version: 1, error: "enrollment_revoked", fingerprint: device.fingerprint,
    });
    await profile.context.close();
  });
}

test("a fast or slow browser clock does not shorten or extend the approval countdown", async ({ browser }) => {
  for (const offset of [3600, -3600]) {
    const profile = await virtualProfile(browser, []);
    const device = await enroll(profile);
    await profile.page.addInitScript(seconds => {
      if (location.pathname.startsWith("/r/")) Date.now = () => new Date().getTime() + seconds * 1000;
    }, offset);
    await requestWith(profile, device, offset > 0 ? "approve" : "deny", {
      beforeApprove: async envelope => {
        const remaining = await profile.page.locator("#remaining").innerText();
        expect(remaining).toMatch(/^\d+s left$/);
        const seconds = Number.parseInt(remaining, 10);
        expect(seconds).toBeGreaterThan(0);
        expect(seconds).toBeLessThanOrEqual(envelope.expires_at - envelope.issued_at);
      },
    });
    await profile.context.close();
  }
});

test("two browser profiles enroll independently and own their approvals", async ({ browser }) => {
  const consoleErrors = [];
  const first = await virtualProfile(browser, consoleErrors);
  const second = await virtualProfile(browser, consoleErrors);
  const firstDevice = await enroll(first);
  const secondDevice = await enroll(second);

  expect(firstDevice.fingerprint).not.toBe(secondDevice.fingerprint);
  expect(firstDevice.credentialId).not.toBe(secondDevice.credentialId);
  expect(firstDevice.boxSecret).not.toBe(secondDevice.boxSecret);
  expect(firstDevice.apiToken).not.toBe(secondDevice.apiToken);

  await requestWith(first, firstDevice, "approve");
  await first.page.goto("about:blank");
  await requestWith(first, firstDevice, "approve");
  await requestWith(second, secondDevice, "deny");

  expect(consoleErrors).toEqual([]);
  await first.cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: first.authenticatorId });
  await second.cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: second.authenticatorId });
  await first.context.close();
  await second.context.close();
});

test("two enrollments share one browser endpoint and the remaining enrollment approves after revoke", async ({ browser }) => {
  const consoleErrors = [];
  const profile = await virtualProfile(browser, consoleErrors, { consoleLocations: true });
  const networkErrors = [], enrollmentSubmissions = [];
  profile.page.on("requestfailed", request => networkErrors.push(request));
  profile.page.on("request", request => {
    if (request.frame() !== profile.page.mainFrame()) return;
    const enrollment = new URL(request.frame().url()).pathname.match(/^\/enroll\/([0-9a-f-]+)$/);
    if (enrollment && request.method() === "POST" && request.url() === `${origin}/api/v1/enrollments/${enrollment[1]}/submission`) {
      enrollmentSubmissions.push(request.url());
    }
  });
  const enrolled = [await enroll(profile), await enroll(profile)];
  expect(enrollmentSubmissions).toHaveLength(2);
  expect(new Set(enrollmentSubmissions).size).toBe(2);
  // IndexedDB enumerates fingerprints in key order. Revoke the first one so
  // the later request must scan past its stale local credential.
  const [first, second] = enrolled.sort((a, b) => a.fingerprint < b.fingerprint ? -1 : 1);
  expect(first.fingerprint).not.toBe(second.fingerprint);
  const endpoint = `https://push.example/browser-${crypto.randomUUID()}`;
  await profile.page.evaluate(async ({ endpoint, fingerprint }) => {
    await OshiokiPush.createPushBinding(endpoint, fingerprint);
  }, { endpoint, fingerprint: first.fingerprint });
  await profile.context.addInitScript(({ endpoint }) => {
    const bytes = value => {
      let binary = "";
      for (const byte of value) binary += String.fromCharCode(byte);
      return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    };
    // Stub only the platform PushSubscription. Membership registration,
    // revocation, request decryption and WebAuthn approval use the real server.
    const subscription = {
      endpoint, expirationTime: null,
      unsubscribe: async () => { window.__sharedPushUnsubscribed++; return true; },
    };
    // Keep transport keys stable across calls and page reloads. This is a
    // valid uncompressed P-256 generator point, never an enrollment secret.
    const publicKey = Uint8Array.from(atob("BGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfU="), c => c.charCodeAt(0));
    subscription.toJSON = () => ({ keys: { p256dh: bytes(publicKey), auth: bytes(new Uint8Array(16).fill(7)) } });
    window.__sharedPushUnsubscribed = 0;
    Object.defineProperty(navigator, "serviceWorker", { configurable: true, value: { register: async () => ({ pushManager: { getSubscription: async () => subscription } }) } });
    Object.defineProperty(window, "PushManager", { configurable: true, value: function PushManager() {} });
    Object.defineProperty(window, "Notification", { configurable: true, value: { permission: "granted", requestPermission: async () => { throw new Error("unexpected notification prompt"); } } });
  }, { endpoint });
  await navigate(profile.page, `${origin}/setup`);
  const shared = await profile.page.evaluate(async () => {
    const result = await OshiokiPush.syncOwnedPushSubscription();
    return { registered: result.registered, binding: await OshiokiPush.getSetting("pushBinding") };
  });
  expect(shared.registered).toBe(2);
  expect(shared.binding.endpoint).toBe(endpoint);
  expect(Object.keys(shared.binding.registrations).sort()).toEqual([first.fingerprint, second.fingerprint].sort());
  expect(new Set(Object.values(shared.binding.registrations)).size).toBe(2);

  // Explicit membership removal is bearer scoped and preserves the second.
  const removed = await profile.page.evaluate(async ({ first, second, id }) => {
    const response = await fetch(`/api/v1/push/subscriptions/${encodeURIComponent(id)}`, { method: "DELETE", headers: { authorization: `Bearer ${first.apiToken}` } });
    const remaining = await fetch("/api/v1/push/status", { headers: { authorization: `Bearer ${second.apiToken}` } });
    return { removed: response.status, remaining: await remaining.json() };
  }, { first, second, id: shared.binding.registrations[first.fingerprint] });
  expect(removed.removed).toBe(204);
  expect(removed.remaining.registered).toBe(true);
  expect(removed.remaining.count).toBe(1);

  const revocation = hook(["revoke", first.fingerprint]);
  const revokedResult = await revocation.exited;
  expect(revokedResult.code, revokedResult.stderr).toBe(0);
  enrolledFingerprints.delete(first.fingerprint);
  expect(consoleErrors).toEqual([]);
  const rejected = [];
  let rejectionContext = "explicit push reconciliation";
  profile.page.on("response", response => {
    if (response.status() < 400) return;
    const request = response.request();
    rejected.push({ context: rejectionContext, method: request.method(), url: response.url(), status: response.status(),
      revokedBearer: request.headers().authorization === `Bearer ${first.apiToken}` });
  });
  const afterRevoke = await profile.page.evaluate(async () => {
    const result = await OshiokiPush.syncOwnedPushSubscription();
    return { registered: result.registered, failures: result.failures.length, binding: await OshiokiPush.getSetting("pushBinding"), unsubscribed: window.__sharedPushUnsubscribed };
  });
  expect(afterRevoke.registered).toBe(1);
  expect(afterRevoke.failures).toBe(1);
  expect(afterRevoke.binding.registrations[first.fingerprint]).toBeUndefined();
  expect(afterRevoke.binding.registrations[second.fingerprint]).toBe(shared.binding.registrations[second.fingerprint]);
  expect(afterRevoke.binding.installation_token).toBe(shared.binding.installation_token);
  expect(afterRevoke.unsubscribed).toBe(0);

  const reads = [], approvals = [];
  profile.page.on("request", request => {
    if (/\/api\/v1\/requests\/[^/]+$/.test(request.url())) reads.push(request.headers().authorization);
    if (request.url().endsWith("/approve")) approvals.push({ url: request.url(), bearer: request.headers().authorization, body: request.postDataJSON() });
  });
  rejectionContext = "remaining enrollment approval";
  await requestWith(profile, second, "approve");
  expect(reads).toContain(`Bearer ${first.apiToken}`);
  expect(reads).toContain(`Bearer ${second.apiToken}`);
  expect(approvals).toHaveLength(1);
  expect(approvals[0].bearer).toBe(`Bearer ${second.apiToken}`);
  expect(approvals[0].body.device_fingerprint).toBe(second.fingerprint);
  expect(approvals[0].body.credential_id).toBe(second.credentialId);
  // A revoked credential remains saved locally: explicit reconciliation and
  // approval-page startup each reject its push POST, and the request scan
  // rejects its GET before using the remaining enrollment. Match the exact
  // responses and their browser resource errors; all other errors still fail.
  expect(rejected).toEqual(expect.arrayContaining([
    { context: "explicit push reconciliation", method: "POST", url: `${origin}/api/v1/push/subscriptions`, status: 401, revokedBearer: true },
    { context: "remaining enrollment approval", method: "GET", url: approvals[0].url.replace(/\/approve$/, ""), status: 401, revokedBearer: true },
    { context: "remaining enrollment approval", method: "POST", url: `${origin}/api/v1/push/subscriptions`, status: 401, revokedBearer: true },
  ]));
  expect(rejected).toHaveLength(3);
  const resourceErrors = rejected.map(({ url }) => ({ url,
    text: "Failed to load resource: the server responded with a status of 401 (Unauthorized)" }));
  const byUrl = (a, b) => String(a.url).localeCompare(String(b.url));
  expect(consoleErrors.sort(byUrl)).toEqual(resourceErrors.sort(byUrl));
  // Chromium can report ERR_ABORTED for these requests after exposing their
  // successful HTTP response. Each operation's result is asserted above;
  // accept only its exact route/status, at most once. This is not evidence
  // that navigation caused the cancellation (ack/approve do not navigate).
  const acceptedResponses = new Map([
    ...enrollmentSubmissions.map(url => [`POST ${url}`, 202]),
    [`DELETE ${origin}/api/v1/push/subscriptions/${encodeURIComponent(shared.binding.registrations[first.fingerprint])}`, 204],
    [`POST ${approvals[0].url.replace(/\/approve$/, "/ack")}`, 202],
    [`POST ${approvals[0].url}`, 202],
  ]);
  for (const request of networkErrors) {
    const operation = `${request.method()} ${request.url()}`;
    expect(request.failure()?.errorText, operation).toBe("net::ERR_ABORTED");
    expect(request.resourceType(), operation).toBe("fetch");
    expect(request.isNavigationRequest(), operation).toBe(false);
    expect(request.frame(), operation).toBe(profile.page.mainFrame());
    expect(acceptedResponses.has(operation), operation).toBe(true);
    const response = await request.response();
    expect(response?.status(), operation).toBe(acceptedResponses.get(operation));
    acceptedResponses.delete(operation);
  }
  await profile.cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: profile.authenticatorId });
  await profile.context.close();
});

test("server delivery receipt permits a delayed browser open and approval", async ({ browser }) => {
  const consoleErrors = [];
  const profile = await virtualProfile(browser, consoleErrors);
  const device = await enroll(profile);
  const requestStarted = Date.now();
  const { envelope, processHandle } = await pendingRequest();

  // Ingestion and the durable delivery outbox must produce a fast receipt,
  // even though the browser has not opened the per-request URL yet.
  await waitForMatch(processHandle, /Request delivered; waiting for approver\.\.\./, 5_000);
  expect(Date.now() - requestStarted).toBeLessThan(5_000);

  // Model the real notification path: the operator does not open the browser
  // until ten seconds after sudo started.
  await new Promise((resolve) => setTimeout(resolve, 10_000));
  await navigate(profile.page, `${origin}/healthz`);
  await waitForRouted(profile.page, envelope.request_id, device.apiToken);
  await navigate(profile.page, `${origin}/r/${envelope.request_id}`);
  await expect(profile.page.locator("#request")).toBeVisible();
  await expect(profile.page.locator("#actions")).toBeVisible();
  await waitForMatch(processHandle, /Waiting for approval\.\.\./, 5_000);

  // Keep the approval tap at roughly T+20s, after the page has acknowledged
  // that it opened and checked the sealed request.
  const remaining = 20_000 - (Date.now() - requestStarted);
  if (remaining > 0) await new Promise((resolve) => setTimeout(resolve, remaining));
  await profile.page.getByRole("button", { name: "Approve" }).click();
  await expect(profile.page.locator("#status")).toContainText("Approval sent");
  const result = await processHandle.exited;
  expect(result.code, result.stderr).toBe(0);
  expect(Date.now() - requestStarted).toBeGreaterThanOrEqual(19_000);
  expect(consoleErrors).toEqual([]);

  await profile.cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: profile.authenticatorId });
  await profile.context.close();
});

test("tool approval browser signs approve once and deny as distinct terminal decisions", async ({ browser }) => {
  const consoleErrors = [];
  const profile = await virtualProfile(browser, consoleErrors);
  const device = await enroll(profile);
  await navigate(profile.page, `${origin}/healthz`);
  await exerciseToolDecision(profile, device, "approve");
  await navigate(profile.page, `${origin}/healthz`);
  await exerciseToolDecision(profile, device, "deny");
  expect(consoleErrors).toEqual([]);
  await profile.cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: profile.authenticatorId });
  await profile.context.close();
});

test("cancelling the tool passkey sends no decision", async ({ browser }) => {
  const consoleErrors = [];
  const profile = await virtualProfile(browser, consoleErrors);
  const device = await enroll(profile);
  await navigate(profile.page, `${origin}/healthz`);
  const publicDevice = await profile.page.evaluate(async fingerprint => {
    const response = await fetch(`/api/v1/devices/${fingerprint}`);
    return response.json();
  }, device.fingerprint);
  const connection = await testNatsConnection();
  const requestId = `tool-cancel-${crypto.randomUUID()}`;
  const delivery = await oneMessage(connection, `oshioki.tool.delivery.${requestId}`);
  const acknowledgement = await oneMessage(connection, `oshioki.tool.ack.${requestId}`);
  const verdict = await oneMessage(connection, `oshioki.tool.verdict.${requestId}`);
  await connection.flush();
  const { envelope } = await toolRequestEnvelope(requestId, device, publicDevice);
  connection.publish("oshioki.tool.request", Buffer.from(JSON.stringify(envelope)));
  await connection.flush();
  await delivery.message;
  await navigate(profile.page, `${origin}/t/${requestId}`);
  await acknowledgement.message;
  await profile.page.evaluate(() => {
    navigator.credentials.get = () => Promise.reject(new DOMException("cancelled", "NotAllowedError"));
  });
  await profile.page.getByRole("button", { name: "Deny" }).click();
  await expect(profile.page.locator("#status")).toContainText("No decision was sent");
  await expect(profile.page.locator("#actions")).toBeVisible();
  await expect(Promise.race([verdict.message.then(() => "received"), new Promise(resolve => setTimeout(() => resolve("none"), 300))])).resolves.toBe("none");
  expect(consoleErrors).toEqual([]);
  await connection.drain();
  await profile.cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: profile.authenticatorId });
  await profile.context.close();
});

test("enrollment retries cancelled passkey prompts without a duplicate credential or submission", async ({ browser }) => {
  const consoleErrors = [];
  const { page, context, cdp, authenticatorId } = await virtualProfile(browser, consoleErrors);
  const operator = hook(["enroll"]);
  let submissions = 0;
  page.on("request", request => {
    if (request.method() === "POST" && request.url().endsWith("/submission")) submissions++;
  });
  await navigate(page, `${origin}/setup`);
  await page.locator("#enrollment-url").fill(await enrollmentUrl(operator));
  await page.locator("#continue-enrollment").click();
  const button = page.locator("#enroll");
  await expect(button).toBeVisible();
  await expect(page).not.toHaveURL(/#/);
  await page.evaluate(() => {
    window.prompts = { create: 0, get: 0 };
    for (const method of ["create", "get"]) {
      const original = navigator.credentials[method].bind(navigator.credentials);
      navigator.credentials[method] = async options => {
        if (++window.prompts[method] === 1) throw new DOMException("cancelled", "NotAllowedError");
        return original(options);
      };
    }
  });

  for (const expected of [{ create: 1, get: 0 }, { create: 2, get: 1 }]) {
    await button.click();
    await expect(button).toBeEnabled();
    expect(await page.evaluate(() => window.prompts)).toEqual(expected);
    expect(submissions).toBe(0);
    await expect(page).not.toHaveURL(/#/);
  }
  await expect(page.locator("#status")).toContainText("Continue");
  // Deliver two events in one turn, even if the button has been disabled.
  await button.evaluate(element => {
    element.click();
    element.dispatchEvent(new MouseEvent("click"));
  });
  await confirmFingerprint(page, operator);
  await expect(page.locator("#status")).toContainText("Enrolled as");
  await expect(button).toBeHidden();
  expect((await operator.exited).code).toBe(0);
  enrolledFingerprints.add((await enrolledDevice(page)).fingerprint);
  expect(await page.evaluate(() => window.prompts)).toEqual({ create: 2, get: 2 });
  expect((await cdp.send("WebAuthn.getCredentials", { authenticatorId })).credentials.length).toBe(1);
  expect(submissions).toBe(1);
  expect(consoleErrors).toEqual([]);
  await context.close();
});

test("an aborted enrollment submission does not offer to enroll twice", async ({ browser }) => {
  const { page, context } = await virtualProfile(browser, []);
  await navigate(page, `${origin}/enroll/test-submission#${"A".repeat(43)}`);
  await page.evaluate(() => {
    const fetch = window.fetch;
    window.submissions = 0;
    window.fetch = async (url, options) => {
      if (!url.endsWith("/submission")) return fetch(url, options);
      window.submissions++;
      throw new DOMException("response lost", "AbortError");
    };
  });
  await page.locator("#enroll").click();
  await expect(page.locator("#status")).toContainText("could not be verified");
  await expect(page.locator("#enroll")).toBeHidden();
  expect(await page.evaluate(() => window.submissions)).toBe(1);
  await context.close();
});

test("a mismatched device is neither pinned nor activated and the invitation is spent", async ({ browser }) => {
  const { page, context } = await virtualProfile(browser, []);
  const operator = hook(["enroll"]);
  const url = await enrollmentUrl(operator);
  const id = new URL(url).pathname.split("/").at(-1);
  await navigate(page, url);
  await page.locator("#enroll").click();
  const fingerprint = await deviceFingerprint(page);
  operator.child.stdin.end((fingerprint.startsWith("A") ? "B" : "A") + fingerprint.slice(1) + "\n");
  const result = await operator.exited;
  expect(result.code).not.toBe(0);
  expect(result.stderr).toContain("fingerprint confirmation failed");
  expect(existsSync(join(hookConfigDir, "enrollments", id + ".json"))).toBe(false);
  expect((await hook(["status"]).exited).stdout).not.toContain(fingerprint);
  const status = await page.evaluate(id => fetch(`/api/v1/enrollments/${id}/status`).then(r => r.json()), id);
  expect(status.status).not.toBe("active");
  await context.close();
});

test("enrollment resumes with the same secret and rejects expired local state", async ({ browser }) => {
  const consoleErrors = [];
  const profile = await virtualProfile(browser, consoleErrors);
  const device = await enrollAfterResume(profile);
  expect(device).toBeTruthy();
  expect(consoleErrors).toEqual([]);

  expect(hookConfigDir).toBeTruthy();
  const enrollmentId = "00000000-0000-4000-8000-000000000001";
  const enrollmentDirectory = join(hookConfigDir, "enrollments");
  mkdirSync(enrollmentDirectory, { recursive: true });
  const expiredPath = join(enrollmentDirectory, `${enrollmentId}.json`);
  writeFileSync(expiredPath, JSON.stringify({
    version: 1,
    enrollment_id: enrollmentId,
    secret: "A".repeat(43),
    expires_at: 1,
  }), { mode: 0o600 });
  try {
    const expired = hook(["enroll", "--resume", enrollmentId]);
    const expiredResult = await expired.exited;
    expect(expiredResult.code).not.toBe(0);
    expect(expiredResult.stderr).toContain("enrollment expired");
    expect(existsSync(expiredPath)).toBe(false);

    const invalid = hook(["enroll", "--resume", "../../outside"]);
    const invalidResult = await invalid.exited;
    expect(invalidResult.code).not.toBe(0);
    expect(invalidResult.stderr).toContain("invalid enrollment id");
  } finally {
    rmSync(expiredPath, { force: true });
  }

  await profile.cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: profile.authenticatorId });
  await profile.context.close();
});

test("ciphertext tampering fails before request rendering", async ({ browser }) => {
  const consoleErrors = [];
  const profile = await virtualProfile(browser, consoleErrors);
  const device = await enroll(profile);
  const { envelope, processHandle } = await pendingRequest();
  await navigate(profile.page, `${origin}/healthz`);
  await waitForRouted(profile.page, envelope.request_id, device.apiToken);
  const owned = await apiRequest(envelope.request_id, device.apiToken);
  expect(owned.status).toBe(200);
  const tampered = owned.body;
  const ciphertext = tampered.sealed.ciphertext;
  tampered.sealed.ciphertext = `${ciphertext[0] === "A" ? "B" : "A"}${ciphertext.slice(1)}`;

  await profile.page.route(`**/api/v1/requests/${envelope.request_id}`, async (route) => {
    await route.fulfill({ status: 200, contentType: "application/json", json: tampered });
  });
  await navigate(profile.page, `${origin}/r/${envelope.request_id}`);
  await expect(profile.page.locator("#status")).toHaveText("This request could not be verified.");
  await expect(profile.page.locator("#request")).toBeHidden();
  await expect(profile.page.locator("#actions")).toBeHidden();
  expect(consoleErrors).toHaveLength(1);
  expect(consoleErrors[0]).toMatch(/ciphertext cannot be decrypted using that key/);

  await profile.page.unroute(`**/api/v1/requests/${envelope.request_id}`);
  await profile.cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: profile.authenticatorId });
  await profile.context.close();
});
