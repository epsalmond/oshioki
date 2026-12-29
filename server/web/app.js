"use strict";

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });
const REGISTRATION_DOMAIN = enc.encode("oshioki/enroll/registration/v1\0");
const PROOF_DOMAIN = enc.encode("oshioki/enroll/proof/v1\0");
const TRANSCRIPT_DOMAIN = enc.encode("oshioki/enroll/transcript/v1\0");
const APPROVE_DOMAIN = enc.encode("oshioki/approve/v1\0");
// Contextual sudo authentication has its own challenge domain, so a command
// approval signature can never satisfy an authentication verifier.
const AUTH_CHALLENGE_DOMAIN = enc.encode("oshioki/authenticate/sudo/v1\0");
const TOOL_APPROVE_DOMAIN = enc.encode("oshioki/tool-approval/approve/v1\0");
const TOOL_DENY_DOMAIN = enc.encode("oshioki/tool-approval/deny/v1\0");
const UAC_WIRE_VERSION = 6;
const UAC_APPROVE_CHALLENGE_DOMAIN = enc.encode("oshioki/uac/approve/v1\0");
const UAC_DENY_KEY_DOMAIN = enc.encode("oshioki/uac/deny-key/v1\0");
const UAC_DENY_MAC_DOMAIN = enc.encode("oshioki/uac/deny/v1\0");

function b64(bytes) {
  return sodium.to_base64(new Uint8Array(bytes), sodium.base64_variants.URLSAFE_NO_PADDING);
}
function unb64(value) {
  if (value.includes("=")) throw new Error("padded base64url rejected");
  return sodium.from_base64(value, sodium.base64_variants.URLSAFE_NO_PADDING);
}
function concat(...parts) {
  const length = parts.reduce((sum, part) => sum + part.length, 0);
  const output = new Uint8Array(length); let offset = 0;
  for (const part of parts) { output.set(part, offset); offset += part.length; }
  return output;
}
function lengthPrefix(value) {
  const prefix = new Uint8Array(8); new DataView(prefix.buffer).setBigUint64(0, BigInt(value.length));
  return concat(prefix, value);
}
async function hmac(key, data) {
  const cryptoKey = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, data));
}
async function enrollmentMac(secret, domain, fields) {
  const derived = await hmac(secret, domain);
  return hmac(derived, concat(...fields.map(lengthPrefix)));
}
async function sha256(...parts) { return new Uint8Array(await crypto.subtle.digest("SHA-256", concat(...parts))); }
async function uacApproveChallenge(raw) {
  return sha256(UAC_APPROVE_CHALLENGE_DOMAIN, raw);
}
async function deriveUacDenyKey(sharedSecret) {
  return hmac(UAC_DENY_KEY_DOMAIN, sharedSecret);
}
async function uacDenyMac(denyKey, raw, requestId, deviceFingerprint) {
  const requestHash = await sha256(raw);
  return hmac(denyKey, concat(
    UAC_DENY_MAC_DOMAIN,
    requestHash,
    lengthPrefix(enc.encode(requestId)),
    lengthPrefix(enc.encode(deviceFingerprint)),
  ));
}

function openDb() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open("oshioki", 2);
    request.onupgradeneeded = (event) => {
      if (event.oldVersion < 1) request.result.createObjectStore("devices", { keyPath: "fingerprint" });
      if (event.oldVersion < 2) request.result.createObjectStore("settings", { keyPath: "key" });
    };
    request.onerror = () => reject(request.error); request.onsuccess = () => resolve(request.result);
  });
}
async function putDevice(device) {
  const db = await openDb();
  await new Promise((resolve, reject) => { const tx = db.transaction("devices", "readwrite"); tx.objectStore("devices").put(device); tx.oncomplete = resolve; tx.onerror = () => reject(tx.error); });
  db.close();
}
async function allDevices() {
  const db = await openDb();
  const devices = await new Promise((resolve, reject) => { const request = db.transaction("devices").objectStore("devices").getAll(); request.onsuccess = () => resolve(request.result); request.onerror = () => reject(request.error); });
  db.close(); return devices;
}
async function deviceByFingerprint(fingerprint) {
  if (typeof fingerprint !== "string" || !fingerprint) return null;
  const db = await openDb();
  const device = await new Promise((resolve, reject) => {
    const request = db.transaction("devices").objectStore("devices").get(fingerprint);
    request.onsuccess = () => resolve(request.result || null); request.onerror = () => reject(request.error);
  });
  db.close(); return device;
}
async function getSetting(key) {
  const db = await openDb();
  const setting = await new Promise((resolve, reject) => {
    const request = db.transaction("settings").objectStore("settings").get(key);
    request.onsuccess = () => resolve(request.result?.value); request.onerror = () => reject(request.error);
  });
  db.close(); return setting;
}
async function setSetting(key, value) {
  const db = await openDb();
  await new Promise((resolve, reject) => {
    const tx = db.transaction("settings", "readwrite");
    tx.objectStore("settings").put({ key, value });
    tx.oncomplete = resolve; tx.onerror = () => reject(tx.error); tx.onabort = () => reject(tx.error || new Error("settings transaction aborted"));
  });
  db.close();
}
// The binding's capability is created atomically before its first POST. Two
// tabs must never persist different candidates for the same browser endpoint.
const PUSH_BINDING_KEY = "pushBinding";
async function changePushBinding(change) {
  const db = await openDb();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction("settings", "readwrite");
      const store = tx.objectStore("settings");
      const request = store.get(PUSH_BINDING_KEY);
      let result;
      request.onsuccess = () => {
        try {
          result = change(request.result?.value, store);
          if (result !== undefined) store.put({ key: PUSH_BINDING_KEY, value: result });
        } catch (error) { tx.abort(); reject(error); }
      };
      tx.oncomplete = () => resolve(result);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error || new Error("notification settings transaction aborted"));
    });
  } finally { db.close(); }
}
async function createPushBinding(endpoint, bootstrapFingerprint) {
  const candidate = {
    version: 1, endpoint,
    installation_token: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32))),
    bootstrap_fingerprint: bootstrapFingerprint, state: "pending", registrations: {},
  };
  return changePushBinding(current => current?.endpoint === endpoint ? current : candidate);
}
function samePushBinding(current, expected) {
  return current?.endpoint === expected.endpoint && current?.installation_token === expected.installation_token;
}
async function savePushRegistration(binding, fingerprint, subscriptionId) {
  let saved = false;
  await changePushBinding((current, store) => {
    if (!samePushBinding(current, binding)) return undefined;
    saved = true;
    const registrations = { ...current.registrations };
    if (subscriptionId === null) delete registrations[fingerprint];
    else registrations[fingerprint] = subscriptionId;
    if (subscriptionId && fingerprint === current.bootstrap_fingerprint) {
      store.delete("pushOwnerFingerprint");
      store.delete("pushSubscriptionId");
    }
    return { ...current, registrations,
      state: subscriptionId && fingerprint === current.bootstrap_fingerprint ? "bound" : current.state };
  });
  return saved;
}
function withPushLifecycle(action) {
  if (!navigator.locks?.request) {
    throw new Error("Notification setup needs a browser with Web Locks support. Existing notifications were preserved.");
  }
  return navigator.locks.request("oshioki-push-lifecycle-v1", { mode: "exclusive" }, action);
}

const PUSH_VERSION = 1;
const MAX_PUSH_REQUEST_ID = 128;
const SAFE_PUSH_ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;

function pushSupport() {
  const root = typeof globalThis === "object" ? globalThis : {};
  const secure = typeof root.isSecureContext === "boolean"
    ? root.isSecureContext
    : typeof location === "object" && (location.protocol === "https:" || location.hostname === "localhost");
  const nav = root.navigator;
  const notification = root.Notification;
  const pushManager = root.PushManager;
  const supported = secure && !!nav?.serviceWorker && !!pushManager && !!notification;
  return { secure, supported, serviceWorker: !!nav?.serviceWorker, pushManager: !!pushManager, notification: !!notification };
}

let pushWorkerPromise;
function registerPushWorker() {
  const support = pushSupport();
  if (!support.supported) return Promise.resolve(null);
  if (!pushWorkerPromise) {
    pushWorkerPromise = navigator.serviceWorker.register("/service-worker-tool-v1.js", { scope: "/" }).catch((error) => {
      pushWorkerPromise = undefined;
      throw error;
    });
  }
  return pushWorkerPromise;
}

function bytesToBase64Url(bytes) {
  const value = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (const byte of value) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function base64UrlToBytes(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("invalid VAPID public key");
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, character => character.charCodeAt(0));
}
async function pushSubscriptionRequest(subscription) {
  if (!subscription || typeof subscription.endpoint !== "string" || !subscription.endpoint) {
    throw new Error("browser did not return a push endpoint");
  }
  const json = typeof subscription.toJSON === "function" ? subscription.toJSON() : {};
  let p256dh = json.keys?.p256dh;
  let auth = json.keys?.auth;
  if ((!p256dh || !auth) && typeof subscription.getKey === "function") {
    p256dh ||= bytesToBase64Url(await subscription.getKey("p256dh"));
    auth ||= bytesToBase64Url(await subscription.getKey("auth"));
  }
  if (typeof p256dh !== "string" || typeof auth !== "string") throw new Error("browser returned incomplete push keys");
  const expiration = subscription.expirationTime ?? json.expirationTime;
  return {
    version: PUSH_VERSION,
    endpoint: subscription.endpoint,
    expiration_time: typeof expiration === "number" && Number.isFinite(expiration) ? Math.floor(expiration / 1000) : null,
    keys: { p256dh, auth },
  };
}
async function pushConfig() {
  const response = await fetch("/api/v1/push/config", { cache: "no-store" });
  if (!response.ok) throw new Error(`push configuration failed ${response.status}`);
  const config = await response.json().catch(() => { throw new Error("invalid push configuration"); });
  if (config.version !== PUSH_VERSION || typeof config.enabled !== "boolean") throw new Error("invalid push configuration");
  return config;
}
function pushRecoveryError() {
  const error = new Error("Notification ownership is unavailable. Use Replace notification subscription to create a fresh endpoint for all saved enrollments.");
  error.pushRecovery = true;
  return error;
}
async function postPushSubscription(device, subscription, installationToken) {
  const response = await fetch("/api/v1/push/subscriptions", {
    method: "POST", cache: "no-store",
    headers: { authorization: `Bearer ${device.apiToken}`, "content-type": "application/json" },
    body: JSON.stringify({ ...await pushSubscriptionRequest(subscription), installation_token: installationToken }),
  });
  if (response.status === 409) throw pushRecoveryError();
  if (!response.ok) {
    const error = new Error(response.status === 401
      ? "A saved enrollment is unavailable or revoked. Other enrollments keep their notifications."
      : `Notification registration failed (${response.status}). Retry Enable notifications.`);
    error.status = response.status;
    throw error;
  }
  const result = await response.json().catch(() => { throw new Error("invalid push registration response"); });
  if (result.version !== PUSH_VERSION || typeof result.subscription_id !== "string" || !result.subscription_id) throw new Error("invalid push registration response");
  return result.subscription_id;
}
async function multiEnrollmentPushConfig() {
  const config = await pushConfig();
  if (config.multi_enrollment !== true) {
    throw new Error("The server needs an update for notifications across saved enrollments. Existing notification settings were preserved.");
  }
  if (!config.enabled || typeof config.vapid_public_key !== "string") throw new Error("Server notifications are not configured.");
  return config;
}
function eligiblePushDevices(devices) {
  return devices.filter(device => typeof device.fingerprint === "string" && device.fingerprint && typeof device.apiToken === "string" && device.apiToken);
}
async function activePushBootstrap(devices) {
  for (const device of devices) {
    // Check bearer validity without attempting to claim an endpoint. Only a
    // confirmed revoked/unavailable credential permits trying the next one.
    const response = await fetch("/api/v1/push/status", {
      cache: "no-store", headers: { authorization: `Bearer ${device.apiToken}` },
    });
    if (response.status === 401) continue;
    if (!response.ok) throw new Error(`Notification enrollment check failed (${response.status}). Retry Enable notifications.`);
    const status = await response.json().catch(() => { throw new Error("invalid push status response"); });
    if (status.version !== PUSH_VERSION || typeof status.enabled !== "boolean" || typeof status.registered !== "boolean"
      || !Number.isSafeInteger(status.count) || status.count < 0) throw new Error("invalid push status response");
    return device;
  }
  throw new Error("No active saved enrollment is available. Save an enrollment before enabling notifications.");
}
async function reconcilePushSubscription(subscription, devices, { freshBootstrap = null } = {}) {
  let binding = await getSetting(PUSH_BINDING_KEY);
  if (binding?.endpoint !== subscription.endpoint) {
    // Read legacy ownership before changing any settings. Claim with that
    // credential first, even when the page is showing a different enrollment.
    const legacyOwner = await getSetting("pushOwnerFingerprint");
    const legacyId = await getSetting("pushSubscriptionId");
    const bootstrap = freshBootstrap || (legacyOwner
      ? devices.find(device => device.fingerprint === legacyOwner)
      : (binding ? await activePushBootstrap(devices) : null));
    if (!bootstrap || (!freshBootstrap && legacyOwner && !legacyId)) throw pushRecoveryError();
    binding = await createPushBinding(subscription.endpoint, bootstrap.fingerprint);
  }
  const failures = [];
  const register = async device => {
    try {
      const id = await postPushSubscription(device, subscription, binding.installation_token);
      if (!await savePushRegistration(binding, device.fingerprint, id)) throw new Error("Notification subscription changed; retry notification setup.");
    } catch (error) {
      if (error.status === 401) await savePushRegistration(binding, device.fingerprint, null);
      throw error;
    }
  };
  let bootstrapped = false;
  if (binding.state === "pending") {
    const bootstrap = devices.find(device => device.fingerprint === binding.bootstrap_fingerprint);
    if (!bootstrap) throw pushRecoveryError();
    // A persisted candidate alone proves nothing. Do not try another bearer
    // until the bootstrap POST has succeeded and bound state is committed.
    try { await register(bootstrap); }
    catch (error) { if (error.status === 401) throw pushRecoveryError(); throw error; }
    const current = await getSetting(PUSH_BINDING_KEY);
    if (!samePushBinding(current, binding)) throw new Error("Notification subscription changed; retry notification setup.");
    binding = current;
    bootstrapped = true;
  }
  for (const device of devices) {
    if (bootstrapped && device.fingerprint === binding.bootstrap_fingerprint) continue;
    try { await register(device); } catch (error) { failures.push(error); }
  }
  const current = await getSetting(PUSH_BINDING_KEY);
  if (!samePushBinding(current, binding)) throw new Error("Notification subscription changed; retry notification setup.");
  return { registered: Object.keys(current.registrations).length, total: devices.length, failures };
}
async function syncOwnedPushSubscription() {
  const support = pushSupport();
  if (!support.supported || Notification.permission !== "granted") return null;
  return withPushLifecycle(async () => {
    await multiEnrollmentPushConfig();
    const registration = await registerPushWorker();
    const subscription = await registration.pushManager.getSubscription();
    if (!subscription) return null;
    return reconcilePushSubscription(subscription, eligiblePushDevices(await allDevices()));
  });
}

async function enablePushForDevice(_device, { replace = false } = {}) {
  const support = pushSupport();
  if (!support.supported) throw new Error("This browser cannot enable Web Push; enrollment remains available without notifications");
  // Permission is requested directly in the click handler, before locking,
  // storage or network I/O. Reconciliation of saved enrollments never prompts.
  const permission = Notification.permission === "granted" ? "granted" : await Notification.requestPermission();
  if (permission !== "granted") throw new Error(permission === "denied"
    ? "Notifications are blocked. Allow them in browser settings, then use Enable notifications."
    : "Notification permission was not granted");
  return withPushLifecycle(async () => {
    const config = await multiEnrollmentPushConfig();
    const devices = eligiblePushDevices(await allDevices());
    if (!devices.length) throw new Error("Save an enrollment before enabling notifications.");
    const registration = await registerPushWorker();
    let subscription = await registration.pushManager.getSubscription();
    // Validate a bootstrap before creating an endpoint or retiring the old
    // one. A failed preflight must leave ordinary retry and notifications usable.
    const freshBootstrap = replace || !subscription ? await activePushBootstrap(devices) : null;
    let retiredEndpoint;
    if (replace && subscription) {
      retiredEndpoint = subscription.endpoint;
      if (!await subscription.unsubscribe()) throw new Error("Could not remove the old browser subscription.");
      subscription = null;
    }
    if (!subscription) {
      const applicationServerKey = base64UrlToBytes(config.vapid_public_key);
      try {
        subscription = await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey });
      } catch {
        throw new Error("The browser could not create a notification subscription. Check notification settings and try again.");
      }
    }
    if (retiredEndpoint && subscription.endpoint === retiredEndpoint) {
      await subscription.unsubscribe();
      throw pushRecoveryError();
    }
    return reconcilePushSubscription(subscription, devices, { freshBootstrap });
  });
}

function pushStatusText(status) {
  if (!status) return "Notification registration has not been checked.";
  const active = `Notifications registered for ${status.registered} of ${status.total} saved enrollments.`;
  return status.failures.length ? `${active} Some enrollments need attention. ${status.failures[0].message}` : active;
}
function setPushText(id, value) {
  const element = typeof document !== "undefined" ? document.getElementById(id) : null;
  if (element) element.textContent = value;
}
async function updatePushUi(device) {
  const support = pushSupport();
  if (!support.supported) {
    setPushText("push-support", "Web Push is unavailable in this browser or context. Enrollment still works. Use a supported HTTPS browser or Home Screen app for notifications.");
    const button = document.getElementById("enable-notifications"); if (button) button.hidden = true;
    return;
  }
  setPushText("push-support", Notification.permission === "granted" ? "This browser allows notifications." : "Tap the button to allow notifications on this device.");
  const button = document.getElementById("enable-notifications"); if (button) button.hidden = false;
  const showError = error => {
    setPushText("push-server", error.message || "Notification registration needs attention.");
    if (button && error.pushRecovery) {
      button.textContent = "Replace notification subscription";
      button.dataset.pushReplace = "true";
    }
  };
  const showResult = result => {
    setPushText("push-server", pushStatusText(result));
    const recovery = result?.failures.find(error => error.pushRecovery);
    if (recovery && button) {
      button.textContent = "Replace notification subscription";
      button.dataset.pushReplace = "true";
    } else if (button) {
      button.textContent = result?.registered > 0 && result.registered === result.total ? "Refresh registration" : "Enable notifications";
      delete button.dataset.pushReplace;
    }
  };
  try {
    const result = await syncOwnedPushSubscription();
    if (result) showResult(result);
    else if (Notification.permission === "granted") setPushText("push-server", "Tap Enable notifications to register all saved enrollments.");
  } catch (error) { showError(error); }
  if (button && !button.dataset.pushBound) {
    button.dataset.pushBound = "true";
    button.addEventListener("click", async () => {
      button.disabled = true;
      try {
        const result = await enablePushForDevice(device, { replace: button.dataset.pushReplace === "true" });
        setPushText("push-support", "This browser allows notifications.");
        showResult(result);
        setPushText("push-help", "Each enrollment keeps its own approval key.");
      } catch (error) { showError(error); }
      finally { button.disabled = false; }
    });
  }
}

function parseEnrollmentUrl(value, origin = location.origin) {
  if (typeof value !== "string" || !value.trim()) throw new Error("paste the complete enrollment URL");
  let parsed;
  try { parsed = new URL(value.trim()); } catch { throw new Error("that is not a valid enrollment URL"); }
  let expectedOrigin;
  try { expectedOrigin = new URL(origin).origin; } catch { throw new Error("this Oshioki origin is invalid"); }
  if (parsed.origin !== expectedOrigin) throw new Error("the enrollment URL must use this Oshioki origin");
  const parts = parsed.pathname.split("/").filter(Boolean);
  if (parts.length !== 2 || parts[0] !== "enroll" || !SAFE_PUSH_ID.test(parts[1])) throw new Error("the URL must point to /enroll/<id>");
  if (parsed.search || !parsed.hash.slice(1) || !/^[A-Za-z0-9_-]{1,256}$/.test(parsed.hash.slice(1))) throw new Error("the enrollment URL must include its fragment secret");
  return `${parsed.pathname}${parsed.hash}`;
}
const pendingKinds = new Map([
  ["request", ["Sudo approval", "r"]],
  ["auth", ["Authenticate sudo", "a"]],
  ["tool", ["Tool permission request", "t"]],
  ["uac", ["Windows UAC", "u"]],
]);

function validatePending({ lane, request_id, expires_at }) {
  if (typeof lane !== "string" || !lane || typeof request_id !== "string" || !SAFE_PUSH_ID.test(request_id) ||
      !Number.isSafeInteger(expires_at) || !Number.isFinite(new Date(expires_at * 1000).getTime())) {
    throw new Error("invalid pending request");
  }
  return pendingKinds.has(lane);
}

function pendingLink({ lane, request_id, expires_at }) {
  const [title, path] = pendingKinds.get(lane);
  const item = document.createElement("li");
  const link = document.createElement("a");
  link.href = "/" + path + "/" + request_id;
  const label = document.createElement("strong");
  label.textContent = title;
  const expiry = document.createElement("span");
  expiry.textContent = "Expires " + new Date(expires_at * 1000).toLocaleTimeString();
  link.append(label, expiry);
  item.append(link);
  return item;
}

function renderInbox(requests, incomplete, removed) {
  const items = [...requests.values()].sort((a, b) => a.expires_at - b.expires_at);
  document.getElementById("pending").replaceChildren(...items.map(pendingLink));
  const status = incomplete ? "Some requests could not be checked. Refresh or use the link on the host."
    : items.length ? "Open a request to review it on this device." : "No requests waiting.";
  text("inbox-status", removed ? "Removed a revoked enrollment. " + status : status);
}

function showInbox(enrolled) {
  for (const id of ["inbox", "push-panel", "add"]) document.getElementById(id).hidden = !enrolled;
  const add = document.getElementById("add");
  document.getElementById("pair").hidden = enrolled && add.getAttribute("aria-expanded") !== "true";
  document.getElementById("setup-heading").hidden = enrolled;
}

function bindAddEnrollment() {
  const add = document.getElementById("add");
  const pair = document.getElementById("pair");
  add.addEventListener("click", () => {
    pair.hidden = !pair.hidden;
    add.setAttribute("aria-expanded", String(!pair.hidden));
    add.textContent = pair.hidden ? "Add an enrollment" : "Cancel";
    if (!pair.hidden) document.getElementById("enrollment-url").focus();
    else document.getElementById("enrollment-url").value = "";
  });
}

// A 401 on a request can mean a different saved enrollment owns it. Remove
// secrets only after an explicit revocation, in the same transaction that
// checks a concurrent enrollment has not replaced the credential.
async function removeRevokedDevice(device) {
  const db = await openDb();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(["devices", "settings"], "readwrite");
      const devices = tx.objectStore("devices");
      const settings = tx.objectStore("settings");
      const read = devices.get(device.fingerprint);
      let removed = false;
      read.onsuccess = () => {
        if (read.result?.apiToken !== device.apiToken) return;
        devices.delete(device.fingerprint);
        removed = true;
        const binding = settings.get(PUSH_BINDING_KEY);
        binding.onsuccess = () => {
          const value = binding.result?.value;
          if (!value?.registrations) return;
          delete value.registrations[device.fingerprint];
          settings.put({ key: PUSH_BINDING_KEY, value });
        };
        const owner = settings.get("pushOwnerFingerprint");
        owner.onsuccess = () => {
          if (owner.result?.value !== device.fingerprint) return;
          settings.delete("pushOwnerFingerprint");
          settings.delete("pushSubscriptionId");
        };
      };
      tx.oncomplete = () => resolve(removed);
      tx.onabort = () => reject(tx.error || new Error("could not remove revoked enrollment"));
    });
  } finally { db.close(); }
}

async function loadInbox() {
  const button = document.getElementById("refresh");
  if (button.disabled) return;
  button.disabled = true;
  try {
    const devices = eligiblePushDevices(await allDevices());
    showInbox(devices.length > 0);
    if (!devices.length) return;
    text("inbox-status", "Checking for requests…");
    const requests = new Map();
    let incomplete = false;
    let removed = false;
    await Promise.all(devices.map(async device => {
      try {
        const response = await fetch("/api/v1/browser/pending?v=2", {
          cache: "no-store", redirect: "error", headers: { authorization: "Bearer " + device.apiToken },
        });
        const data = await response.json();
        if (response.status === 410 && data.version === 1 && data.error === "enrollment_revoked" &&
            data.fingerprint === device.fingerprint) {
          if (await removeRevokedDevice(device)) removed = true;
          return;
        }
        if (!response.ok || data.version !== 1 || !Array.isArray(data.requests)) throw new Error();
        for (const entry of data.requests) {
          if (!validatePending(entry)) continue;
          requests.set(entry.lane + ":" + entry.request_id, entry);
        }
      } catch { incomplete = true; }
    }));
    const active = eligiblePushDevices(await allDevices());
    if (!active.length) {
      showInbox(false);
      if (removed) text("status", "This enrollment was revoked. Use a new link from the host to enroll again.");
      return;
    }
    renderInbox(requests, incomplete, removed);
    void updatePushUi(active[0]).catch(() => setPushText("push-server", "Notification registration needs attention."));
  } finally { button.disabled = false; }
}

async function setupPage() {
  void registerPushWorker().catch(error => console.error(error));
  const input = document.getElementById("enrollment-url");
  const button = document.getElementById("continue-enrollment");
  button.addEventListener("click", () => {
    try {
      const target = parseEnrollmentUrl(input.value);
      input.value = "";
      // Keep the secret in the fragment until enrollment() immediately
      // consumes it; the next history entry has no fragment and no storage.
      location.assign(target);
    } catch (error) { text("status", error.message); }
  });
  bindAddEnrollment();
  const refresh = () => loadInbox().catch(() => text("status", "Could not read saved enrollments. Check browser storage and try again."));
  document.getElementById("refresh").addEventListener("click", refresh);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") void refresh();
  });
  await refresh();
}

function initializePushPage() {
  void registerPushWorker().catch(error => console.error(error));
  if (pushSupport().supported && Notification.permission === "granted") {
    void syncOwnedPushSubscription().catch(error => console.error(error));
  }
}
function requestId() { return location.pathname.split("/").filter(Boolean).at(-1); }
// Match protocol/src/terminal.rs, including format controls outside the BMP.
// Only escape display text. Challenges always use the original bytes.
const REVIEW_ESCAPE = /[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}\u2028\u2029\u2800]/gu;
function escapeHidden(value) {
  return value.replace(REVIEW_ESCAPE, character =>
    "\\u{" + character.codePointAt(0).toString(16).padStart(4, "0") + "}");
}
function escapeReview(value) {
  // As in the native view, escape only the brace in a literal escape prefix.
  return escapeHidden(String(value).replaceAll("\\u{", "\\u\\u{007b}"));
}
function ltrElement() {
  const element = document.createElement("bdi");
  element.dir = "ltr";
  return element;
}
function isolated(display) {
  const element = ltrElement();
  // Adjacent RTL words can trade places even in an LTR field. Isolate each
  // word from its neighbours and punctuation, without adding text to copies.
  let start = 0;
  for (const match of display.matchAll(/[\p{L}\p{M}\p{N}]+/gu)) {
    if (!/[^\x00-\x7f]/.test(match[0])) continue;
    const word = ltrElement();
    word.textContent = match[0];
    element.append(display.slice(start, match.index), word);
    start = match.index + match[0].length;
  }
  element.append(display.slice(start));
  return element;
}
function review(id, value, escape = escapeReview) {
  document.getElementById(id).replaceChildren(isolated(escape(value)));
}
// Only the formatter supplies line breaks. Keep each argument or process
// separate so right-to-left text cannot affect the next value.
function reviewLines(id, display, separator = "\n") {
  const fragment = document.createDocumentFragment();
  for (const line of display.split("\n")) {
    if (fragment.firstChild) fragment.append(separator);
    fragment.append(isolated(line));
  }
  document.getElementById(id).replaceChildren(fragment);
}
function reviewAccount(id, name, uid) {
  const number = isolated(escapeReview(uid));
  document.getElementById(id).replaceChildren(...(name
    ? [isolated(escapeReview(name)), " (UID ", number, ")"] : ["UID ", number]));
}
// The target account is what the approval grants, so it is always shown,
// including sudo's implicit root default. The number is not resolved to a
// name here: the account lives on the requesting host, not in this browser.
function runAsLabel(uid) { return uid === 0 ? "UID 0 · root on Unix · SYSTEM on Windows" : `UID ${uid}`; }
// Quote empty and non-plain arguments after escaping their contents.
const PLAIN_ARGUMENT = /^[A-Za-z0-9@%+=:,./_-]+$/;
function quoteArgument(argument) {
  argument = escapeReview(argument);
  return PLAIN_ARGUMENT.test(argument) ? argument : `'${argument.split("'").join("'\\''")}'`;
}
// JSON-like quoting makes environment names and values unambiguous without
// putting attacker-controlled markup in the page. Escape non-ASCII characters
// as well: look-alike Unicode and invisible format characters must not make a
// signed variable appear to be a different one.
function quoteReviewString(value) {
  if (typeof value !== "string") throw new Error("request field is not a string");
  let escaped = '"';
  for (const character of value) {
    const code = character.codePointAt(0);
    if (character === "\\") escaped += "\\\\";
    else if (character === '"') escaped += '\\"';
    else if (character === "\b") escaped += "\\b";
    else if (character === "\f") escaped += "\\f";
    else if (character === "\n") escaped += "\\n";
    else if (character === "\r") escaped += "\\r";
    else if (character === "\t") escaped += "\\t";
    else if (code < 0x20 || code === 0x7f || code > 0x7e) {
      escaped += code <= 0xffff
        ? `\\u${code.toString(16).padStart(4, "0")}`
        : `\\u{${code.toString(16)}}`;
    } else escaped += character;
  }
  return `${escaped}"`;
}
function formatEnvironment(environment) {
  if (!Array.isArray(environment)) throw new Error("request environment is not a list");
  return environment.map((entry, index) => {
    if (!entry || typeof entry.name !== "string" || typeof entry.value !== "string") {
      throw new Error("request environment entry is invalid");
    }
    return `[${index}] name=${quoteReviewString(entry.name)} value=${quoteReviewString(entry.value)}`;
  }).join("\n") || "(none)";
}
function text(id, value) { document.getElementById(id).textContent = value; }
function failure(error) { console.error(error); text("status", "This request could not be verified."); }

// Match device_fingerprint in protocol/src/v1.rs using the browser's own
// registration data. The authenticator embeds the COSE key after the ID.
async function enrollmentFingerprint(id, authData, boxKey) {
  const end = 55 + id.length;
  if (authData.length <= end || (authData[53] << 8 | authData[54]) !== id.length ||
      !id.every((byte, i) => authData[55 + i] === byte)) throw new Error("invalid registration data");
  const hash = await sha256(enc.encode("oshioki/fingerprint/v1\0"),
    lengthPrefix(id), lengthPrefix(authData.slice(end)), boxKey);
  return b64(hash.slice(0, 16));
}

async function enrollment() {
  const enrollmentId = requestId();
  // Remove the enrollment secret before any asynchronous initialization. A
  // crash or closed tab during sodium startup must not leave it in history.
  const fragment = location.hash.slice(1);
  history.replaceState(null, "", location.pathname);
  await sodium.ready;
  if (!fragment) throw new Error("missing enrollment secret");
  const secret = unb64(fragment); if (secret.length !== 32) throw new Error("bad enrollment secret");
  const registrationChallenge = await enrollmentMac(secret, REGISTRATION_DOMAIN, []);
  const homeScreen = document.getElementById("home-screen");
  if (homeScreen) homeScreen.hidden = navigator.standalone === true || window.matchMedia("(display-mode: standalone)").matches;
  const button = document.getElementById("enroll"); button.hidden = false; text("status", "Create a passkey for this browser. Your device may ask for Face ID, a fingerprint or a PIN.");
  // If the second prompt is cancelled, use the passkey already created on this page.
  let credential;
  button.addEventListener("click", async function continueEnrollment() {
    button.disabled = true;
    text("status", "Complete the passkey prompts to enroll this browser.");
    let proof;
    try {
      credential ??= await navigator.credentials.create({ publicKey: {
        challenge: registrationChallenge, rp: { id: location.hostname, name: "Sudo approval" },
        user: { id: crypto.getRandomValues(new Uint8Array(32)), name: `sudo-${enrollmentId}`, displayName: "Sudo approval" },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }], timeout: 120000,
        authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
        attestation: "none",
      }});
      const box = sodium.crypto_box_keypair();
      const apiTokenBytes = crypto.getRandomValues(new Uint8Array(32)); const apiToken = b64(apiTokenBytes);
      const apiTokenHash = await sha256(enc.encode(apiToken));
      const label = `${navigator.platform || "browser"} ${new Date().toISOString().slice(0, 10)}`;
      const proofChallenge = await enrollmentMac(secret, PROOF_DOMAIN, [new Uint8Array(credential.rawId), box.publicKey, apiTokenHash, enc.encode(label)]);
      proof = await navigator.credentials.get({ publicKey: { challenge: proofChallenge, rpId: location.hostname,
        allowCredentials: [{ type: "public-key", id: credential.rawId }], userVerification: "required", timeout: 120000 } });
      const fields = [enc.encode(enrollmentId), new Uint8Array(credential.response.clientDataJSON), new Uint8Array(credential.response.attestationObject),
        new Uint8Array(proof.response.authenticatorData), new Uint8Array(proof.response.clientDataJSON), new Uint8Array(proof.response.signature),
        new Uint8Array(credential.rawId), box.publicKey, apiTokenHash, enc.encode(label)];
      const fingerprint = await enrollmentFingerprint(fields[6], new Uint8Array(credential.response.getAuthenticatorData()), box.publicKey);
      const submission = { kind: "webauthn", version: 1, enrollment_id: enrollmentId, registration_client_data_json: b64(fields[1]), attestation_object: b64(fields[2]),
        proof_authenticator_data: b64(fields[3]), proof_client_data_json: b64(fields[4]), proof_signature: b64(fields[5]), credential_id: b64(fields[6]),
        box_public_key: b64(fields[7]), api_token_hash: b64(fields[8]), label, transcript_hmac: b64(await enrollmentMac(secret, TRANSCRIPT_DOMAIN, fields)) };
      const response = await fetch(`/api/v1/enrollments/${enrollmentId}/submission`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(submission) });
      if (!response.ok) throw new Error(`submission failed ${response.status}`);
      button.hidden = true;
      if (homeScreen) homeScreen.hidden = true;
      text("status", "Check that the host shows webauthn. Type this fingerprint on the host, keeping upper and lower case.");
      text("fingerprint", [fingerprint.slice(0, 4), fingerprint.slice(4, 8), fingerprint.slice(8, 12)].join(" "));
      const full = document.getElementById("full-fingerprint");
      if (full) {
        full.hidden = false;
        text("full-value", fingerprint);
      }
      for (let attempt = 0; attempt < 300; attempt += 1) {
        await new Promise(resolve => setTimeout(resolve, 1000));
        const statusResponse = await fetch(`/api/v1/enrollments/${enrollmentId}/status`);
        if (!statusResponse.ok) throw new Error("status failed"); const status = await statusResponse.json();
        if (status.status === "active") {
          if (status.fingerprint !== fingerprint) throw new Error("activation fingerprint mismatch");
          const device = { fingerprint, credentialId: b64(credential.rawId), boxSecret: b64(box.privateKey), apiToken };
          await putDevice(device);
          text("fingerprint", "");
          if (full) full.hidden = true;
          text("status", `Enrolled as ${fingerprint}. Passkey enrollment is complete.`); button.hidden = true;
          const panel = document.getElementById("push-panel"); if (panel) panel.hidden = false;
          await updatePushUi(device);
          return;
        }
        if (status.status === "expired" || status.status === "rejected") throw new Error(`enrollment ${status.status}`);
      }
      throw new Error("activation timeout");
    } catch (error) {
      // Re-arm only before submission. A lost response may mean the host already enrolled this device.
      if (!proof && (error?.name === "NotAllowedError" || error?.name === "AbortError")) {
        text("status", "Passkey setup did not finish. Tap Continue to try again before the enrollment URL expires.");
        button.addEventListener("click", continueEnrollment, { once: true });
        button.disabled = false;
        return;
      }
      button.hidden = true;
      text("fingerprint", "");
      const full = document.getElementById("full-fingerprint");
      if (full) full.hidden = true;
      if (String(error?.message || error).includes("enrollment expired")) {
        text("status", "This enrollment URL expired. Run sudo oshioki enroll again to get a fresh five-minute URL.");
      } else if (String(error?.message || error).includes("enrollment rejected")) {
        text("status", "The server rejected this enrollment. Run sudo oshioki enroll again.");
      } else failure(error);
    }
  }, { once: true });
}

const EDIT_VERSION = 5;

function commandVersion(context) {
  if (!context) return 1;
  if (context.edit != null) return EDIT_VERSION;
  const fields = ["runas_euid", "runas_gid", "runas_egid", "runas_groups", "chroot",
    "selinux_role", "selinux_type", "apparmor_profile"];
  return context.preserve_groups || fields.some(key => context[key] != null) ? 4 : 1;
}

const MAX_EDIT_ENTRY_BYTES = 65536;
const MAX_EDIT_ARGV_ITEMS = 4096;

function validEditEntry(value) {
  return typeof value === "string"
    && value.length > 0
    && new TextEncoder().encode(value).length <= MAX_EDIT_ENTRY_BYTES
    && !/[\0\r\n]/.test(value);
}

function validateCommandRequest(request, expectedId) {
  if (!request || typeof request !== "object") throw new Error("request mismatch");
  if (request.version !== commandVersion(request.execution)) throw new Error("request mismatch");
  if (expectedId !== undefined && request.request_id !== expectedId) throw new Error("request mismatch");
  const edit = request.execution?.edit;
  if (edit != null) {
    if (typeof edit !== "object" || Array.isArray(edit)) throw new Error("request mismatch");
    if (!Array.isArray(edit.files) || edit.files.length === 0 || !edit.files.every(validEditEntry)) {
      throw new Error("request mismatch");
    }
    if (!Array.isArray(edit.editor_argv) || edit.editor_argv.length === 0 || !edit.editor_argv.every(validEditEntry)) {
      throw new Error("request mismatch");
    }
    if (edit.follow_symlinks !== undefined && typeof edit.follow_symlinks !== "boolean") {
      throw new Error("request mismatch");
    }
    if (!validEditEntry(request.command)) throw new Error("request mismatch");
    const expectedLen = edit.editor_argv.length + 1 + edit.files.length;
    if (!Array.isArray(request.argv) || request.argv.length !== expectedLen || expectedLen > MAX_EDIT_ARGV_ITEMS) {
      throw new Error("request mismatch");
    }
    if (!edit.editor_argv.every((arg, index) => request.argv[index] === arg)) {
      throw new Error("request mismatch");
    }
    if (request.argv[edit.editor_argv.length] !== "--") throw new Error("request mismatch");
    if (!edit.files.every((file, index) => request.argv[edit.editor_argv.length + 1 + index] === file)) {
      throw new Error("request mismatch");
    }
  }
}

function formatEditEditor(command, editorArgv) {
  const argv = editorArgv.map(quoteArgument).join(" ");
  if (editorArgv[0] === command) return argv;
  return `${quoteArgument(command)} (argv ${argv})`;
}

// SVGElement does not implement HTMLElement.prototype.hidden; toggleAttribute
// keeps the `hidden` content attribute in sync for both HTML and SVG elements.
function setHidden(element, hidden) {
  if (!element) return;
  if (typeof element.toggleAttribute === "function") element.toggleAttribute("hidden", hidden);
  else element.hidden = hidden;
}

function executionDetails(context, cwd) {
  const lines = [];
  if (context.edit?.files?.some(path => !path.startsWith("/")) && cwd != null) {
    lines.push(`Working folder: ${quoteReviewString(cwd)}`);
  }
  if (context.caller_cwd != null) lines.push(`Caller folder: ${quoteReviewString(context.caller_cwd)}`);
  if (context.cwd_optional) lines.push("If this folder is unavailable, runs in the caller's folder");
  for (const [key, label] of [["runas_euid", "Effective UID"], ["runas_gid", "GID"], ["runas_egid", "Effective GID"]]) {
    if (context[key] != null) lines.push(`${label}: ${context[key]}`);
  }
  if (context.preserve_groups) lines.push("Keep caller’s supplementary groups");
  if (context.runas_groups != null) lines.push(`Supplementary groups: [${context.runas_groups.join(", ")}]`);
  for (const [key, label] of [["chroot", "Root folder"], ["selinux_role", "SELinux role"], ["selinux_type", "SELinux type"], ["apparmor_profile", "AppArmor profile"]]) {
    if (context[key] != null) lines.push(`${label}: ${quoteReviewString(context[key])}`);
  }
  if (context.edit?.follow_symlinks) lines.push("Follows symbolic links when opening target files");
  return lines.join("\n");
}

// Match the native approval window. Only a short, plain host fits safely in
// the heading. Other names get their own escaped, selectable detail row.
function reviewTitle(action, host) {
  const compact = /^[a-zA-Z0-9._-]{1,16}$/.test(host);
  text("title", compact ? action + " on " + host : action);
  review("host", host);
  for (const id of ["host", "host-label"]) document.getElementById(id).hidden = compact;
}

function hasHiddenChars(value) {
  return typeof value === "string"
    ? escapeHidden(value) !== value
    : Boolean(value && typeof value === "object" && Object.values(value).some(hasHiddenChars));
}

function showReview(request, acknowledgement, warning = "") {
  const message = [warning, hasHiddenChars(request) ? "Hidden characters are shown as escapes." : ""].filter(Boolean).join(" ");
  if (message) {
    text("warning", message);
    document.getElementById("warning").hidden = false;
  }
  text("status", "");
  document.getElementById("request").hidden = false;
  document.getElementById("actions").hidden = false;
  const ring = document.getElementById("ring");
  if (!ring?.setAttribute) return;
  const timer = document.getElementById("timer");
  // Count from the server's acknowledgement using elapsed time. Only the
  // offline preview creates its own requests without an HTTP response.
  const confirmedAt = acknowledgement ? Date.parse(acknowledgement.headers?.get?.("Date")) : Date.now();
  if (!Number.isFinite(confirmedAt)) return; // No reliable countdown. The server enforces expiry.
  const started = performance.now();
  const duration = Math.max(1, request.expires_at - (request.issued_at ?? Math.floor(confirmedAt / 1000)));
  function tick() {
    if (!timer.isConnected || document.getElementById("actions").hidden) {
      timer.hidden = true;
      return;
    }
    const elapsed = performance.now() - started;
    const left = Math.max(0, request.expires_at - Math.floor((confirmedAt + elapsed) / 1000));
    text("remaining", left + "s left");
    ring.setAttribute("stroke-dashoffset", String(100 * (1 - Math.min(1, left / duration))));
    timer.hidden = false;
    if (left > 0) setTimeout(tick, 1000);
    else {
      document.getElementById("actions").hidden = true;
      text("status", "This request has expired. Start a new request on the host.");
    }
  }
  tick();
}

function presentCommand(request, acknowledgement) {
  const effective = request.execution?.runas_euid;
  const edit = request.execution?.edit;
  const commandLabel = document.getElementById("command-label");
  const commandIcon = document.getElementById("command-icon");
  const editIcon = document.getElementById("edit-icon");
  const editorLabel = document.getElementById("editor-label");
  const editorValue = document.getElementById("editor");
  const executionElement = document.getElementById("execution");
  const scopeElement = document.getElementById("signature-scope");
  const details = request.execution ? executionDetails(request.execution, request.cwd) : "";
  let warning = "";

  if (edit) {
    const targetUid = effective ?? request.runas_uid;
    const targetName = targetUid === 0 ? "root" : "UID " + targetUid;
    const count = edit.files.length;
    const action = count === 1 ? "Edit file as " + targetName : "Edit " + count + " files as " + targetName;
    reviewTitle(action, request.host);
    warning = count === 1
      ? `Writes back as ${targetName}. Sudo copies the file to a caller-owned temp copy, so even a read-only viewer grants full write access to this path.`
      : `Writes back as ${targetName}. Sudo copies files to caller-owned temp copies, so even a read-only viewer grants full write access to these paths.`;
    if (commandLabel) {
      text("command-label", (count === 1 ? "File to write as " : "Files to write as ") + targetName);
      commandLabel.hidden = false;
    }
    setHidden(commandIcon, true);
    setHidden(editIcon, false);
    document.getElementById("executable").hidden = true;
    reviewLines("argv", edit.files.map(quoteArgument).join("\n"), "\n");
    if (editorLabel && editorValue) {
      document.getElementById("editor-label-text")?.replaceChildren(
        "Editor (as ", isolated(escapeReview(request.user)), ")",
      );
      if (edit.editor_argv[0] === request.command) {
        reviewLines("editor", edit.editor_argv.map(quoteArgument).join("\n"), " ");
      } else {
        const parts = [isolated(quoteArgument(request.command)), " (argv "];
        for (const [index, arg] of edit.editor_argv.entries()) {
          if (index > 0) parts.push(" ");
          parts.push(isolated(quoteArgument(arg)));
        }
        parts.push(")");
        editorValue.replaceChildren(...parts);
      }
      editorLabel.hidden = false;
      editorValue.hidden = false;
    }
    review("runas", effective == null ? (request.runas_uid === 0 ? "UID 0 · root" : `UID ${request.runas_uid}`)
      : `Real UID ${request.runas_uid} · effective UID ${effective}`);
    if (scopeElement) {
      scopeElement.textContent = count === 1 ? "Signs only this file edit." : `Signs only editing these ${count} files.`;
    }
  } else {
    const title = effective == null && request.runas_uid === 0 ? "Run as administrator" :
      "Run as UID " + (effective ?? request.runas_uid);
    reviewTitle(title, request.host);
    if (commandLabel) commandLabel.hidden = true;
    setHidden(commandIcon, false);
    setHidden(editIcon, true);
    if (editorLabel) editorLabel.hidden = true;
    if (editorValue) editorValue.hidden = true;
    review("runas", effective == null ? runAsLabel(request.runas_uid) :
      `Real UID ${request.runas_uid} · effective UID ${effective}`);
    review("command", request.command, quoteArgument);
    document.getElementById("executable").hidden = request.command === request.argv[0];
    reviewLines("argv", request.argv.map(quoteArgument).join("\n"), " ");
    if (scopeElement) scopeElement.textContent = "Signs only this command.";
  }

  reviewAccount("user", request.user, request.uid);
  review("session", request.session ?? "—");
  review("cwd", request.cwd);
  reviewLines("process-chain", request.pid_chain.map(escapeReview).join("\n") || "Unavailable", "  →  ");
  if (details) {
    reviewLines("execution", details);
    executionElement.classList?.toggle("edit-details", Boolean(edit));
    executionElement.hidden = false;
  } else {
    executionElement.classList?.remove("edit-details");
    executionElement.hidden = true;
  }
  const reasonBox = document.getElementById("agent-reason");
  if (reasonBox) {
    if (request.reason) {
      review("reason", request.reason);
      reasonBox.hidden = false;
    } else {
      reasonBox.hidden = true;
    }
  }
  const environment = request.env ?? [];
  text("env-label", "Environment (" + environment.length + ")");
  reviewLines("env", formatEnvironment(environment));
  showReview(request, acknowledgement, warning);
}

function presentAuthentication(request, acknowledgement) {
  const { trusted, submitted } = request;
  reviewTitle("Authenticate sudo", trusted.host);
  reviewAccount("principal", trusted.pam_user, trusted.pam_uid);
  reviewAccount("invoking-user", trusted.invoking_user, trusted.invoking_uid);
  review("service", trusted.service);
  review("tty", trusted.tty || "Unavailable");
  review("session", submitted.session ?? submitted.agent_label ?? "—");
  review("cwd", submitted.invocation.cwd ?? "Unavailable");
  reviewLines("invocation", formatInvocation(submitted.invocation), " ");
  const reasonBox = document.getElementById("agent-reason");
  if (reasonBox) {
    if (submitted.reason) {
      review("reason", submitted.reason);
      reasonBox.hidden = false;
    } else {
      reasonBox.hidden = true;
    }
  }
  for (const id of ["invocation-note", "cancel-note"]) document.getElementById(id).hidden = false;
  const status = submitted.invocation.status;
  showReview(request, acknowledgement, status === "truncated" ? "Host supplied a partial command."
    : status === "unavailable" ? "Host command is unavailable." : "");
}

function presentTool(request, acknowledgement) {
  const context = request.context || {};
  review("harness", request.harness);
  review("tool", request.tool_name);
  review("cwd", request.cwd);
  review("permission-mode", context.permission_mode || "not supplied");
  review("session", context.session_id || "not supplied");
  // Keep the original JSON's numbers and backslashes. JSON allows no
  // unescaped \u{ prefix, so inserted escapes are already distinct.
  review("tool-input", request.native_event_json, escapeHidden);
  if (request.description) {
    review("description", request.description);
    document.getElementById("description").hidden = false;
    document.getElementById("agent-context").hidden = false;
  }
  showReview(request, acknowledgement);
  for (const element of ["input-heading", "tool-input", "cancel-note"]) {
    document.getElementById(element).hidden = false;
  }
}

async function approval() {
  await sodium.ready; const id = requestId(); let selected;
  for (const device of await allDevices()) {
    const response = await fetch(`/api/v1/requests/${id}`, { headers: { authorization: `Bearer ${device.apiToken}` } });
    if (response.status === 401) continue; if (!response.ok) throw new Error(`request failed ${response.status}`);
    selected = { device, payload: await response.json() }; break;
  }
  if (!selected) throw new Error("no enrolled browser profile owns this request");
  const sealed = selected.payload.sealed; const shared = sodium.crypto_scalarmult(unb64(selected.device.boxSecret), unb64(sealed.ephemeral_pub));
  if (shared.every(value => value === 0)) throw new Error("invalid shared secret");
  const raw = sodium.crypto_aead_chacha20poly1305_ietf_decrypt(null, unb64(sealed.ciphertext), null, unb64(sealed.nonce), shared);
  const request = JSON.parse(dec.decode(raw));
  validateCommandRequest(request, id);
  const acknowledgement = await fetch(`/api/v1/requests/${id}/ack`, { method: "POST", headers: { authorization: `Bearer ${selected.device.apiToken}`, "content-type": "application/json" }, body: JSON.stringify({ type: "alive", version: 1, request_id: id }) });
  if (!acknowledgement.ok) throw new Error(`acknowledgement failed ${acknowledgement.status}`);
  presentCommand(request, acknowledgement);
  const headers = { authorization: `Bearer ${selected.device.apiToken}`, "content-type": "application/json" };
  const approve = document.getElementById("approve");
  const deny = document.getElementById("deny");
  let sending = false;
  async function submit(action) {
    if (sending) return;
    sending = true;
    approve.disabled = deny.disabled = true;
    try {
      const body = { version: 1, request_id: id, device_fingerprint: selected.device.fingerprint };
      if (action === "approve") {
        const challenge = await sha256(APPROVE_DOMAIN, raw);
        const assertion = await navigator.credentials.get({ publicKey: { challenge, rpId: location.hostname,
          allowCredentials: [{ type: "public-key", id: unb64(selected.device.credentialId) }], userVerification: "required", timeout: 90000 } });
        Object.assign(body, { credential_id: b64(assertion.rawId), authenticator_data: b64(assertion.response.authenticatorData),
          client_data_json: b64(assertion.response.clientDataJSON), signature: b64(assertion.response.signature) });
      }
      const response = await fetch(`/api/v1/requests/${id}/${action}`, { method: "POST", headers, body: JSON.stringify(body) });
      if (!response.ok) throw new Error("decision failed");
      text("status", action === "approve" ? "Approval sent." : "Denied.");
      document.getElementById("actions").hidden = true;
    } catch (error) {
      text("status", error?.name === "NotAllowedError" || error?.name === "AbortError"
        ? "Passkey cancelled. No decision was sent. Try again or close this page."
        : "Could not confirm delivery. Check the terminal before trying again.");
      sending = false;
      approve.disabled = deny.disabled = false;
    }
  }
  approve.addEventListener("click", () => submit("approve"));
  deny.addEventListener("click", () => submit("deny"));
}

async function toolApproval() {
  await sodium.ready;
  const id = requestId();
  let selected;
  for (const device of await allDevices()) {
    const response = await fetch(`/api/v1/tool-requests/${id}`, {
      headers: { authorization: `Bearer ${device.apiToken}` },
      cache: "no-store",
    });
    if (response.status === 401) continue;
    if (!response.ok) throw new Error(`tool request failed ${response.status}`);
    selected = { device, payload: await response.json() };
    break;
  }
  if (!selected) throw new Error("no enrolled browser profile owns this tool request");
  if (!window.PublicKeyCredential || !navigator.credentials) {
    text("status", "This browser cannot use a passkey. The native permission prompt remains available.");
    return;
  }
  const sealed = selected.payload.sealed;
  const shared = sodium.crypto_scalarmult(unb64(selected.device.boxSecret), unb64(sealed.ephemeral_pub));
  if (shared.every(value => value === 0)) throw new Error("invalid shared secret");
  const raw = sodium.crypto_aead_chacha20poly1305_ietf_decrypt(
    null, unb64(sealed.ciphertext), null, unb64(sealed.nonce), shared,
  );
  const requestText = dec.decode(raw);
  const request = JSON.parse(requestText);
  if (request.type !== "tool_approval_request" || request.version !== 3 || request.request_id !== id) {
    throw new Error("tool request mismatch");
  }
  const nativeEvent = JSON.parse(request.native_event_json);
  const normalize = value => Array.isArray(value)
    ? value.map(normalize)
    : value && typeof value === "object"
      ? Object.fromEntries(Object.keys(value).sort().map(key => [key, normalize(value[key])]))
      : value;
  if (nativeEvent.hook_event_name !== request.event
      || nativeEvent.tool_name !== request.tool_name
      || JSON.stringify(normalize(nativeEvent.tool_input)) !== JSON.stringify(normalize(request.tool_input))
      || nativeEvent.cwd !== request.cwd) {
    throw new Error("tool event does not match the signed review fields");
  }
  const headers = {
    authorization: `Bearer ${selected.device.apiToken}`,
    "content-type": "application/json",
  };
  const acknowledgement = await fetch(`/api/v1/tool-requests/${id}/ack`, {
    method: "POST",
    headers,
    body: JSON.stringify({ type: "tool_approval_ack", version: 3, request_id: id }),
  });
  if (!acknowledgement.ok) throw new Error(`tool acknowledgement failed ${acknowledgement.status}`);

  presentTool(request, acknowledgement);

  let sending = false;
  const submit = async action => {
    if (sending) return;
    sending = true;
    const approveButton = document.getElementById("approve");
    const denyButton = document.getElementById("deny");
    approveButton.disabled = true;
    denyButton.disabled = true;
    try {
      const domain = action === "approve" ? TOOL_APPROVE_DOMAIN : TOOL_DENY_DOMAIN;
      const challenge = await sha256(domain, raw);
      const assertion = await navigator.credentials.get({ publicKey: {
        challenge,
        rpId: location.hostname,
        allowCredentials: [{ type: "public-key", id: unb64(selected.device.credentialId) }],
        userVerification: "required",
        timeout: 90000,
      }});
      const decision = {
        type: action === "approve" ? "tool_approval_approve_webauthn" : "tool_approval_deny_webauthn",
        version: 3,
        request_id: id,
        device_fingerprint: selected.device.fingerprint,
        credential_id: b64(assertion.rawId),
        authenticator_data: b64(assertion.response.authenticatorData),
        client_data_json: b64(assertion.response.clientDataJSON),
        signature: b64(assertion.response.signature),
      };
      const response = await fetch(`/api/v1/tool-requests/${id}/decision`, {
        method: "POST",
        headers,
        body: JSON.stringify({ request_json: requestText, decision }),
      });
      if (!response.ok) throw new Error(`tool decision failed ${response.status}`);
      text("status", action === "approve" ? "Approved once." : "Denied.");
      document.getElementById("actions").hidden = true;
      document.getElementById("cancel-note").hidden = true;
    } catch (error) {
      if (error?.name === "NotAllowedError" || error?.name === "AbortError") {
        text("status", "Passkey cancelled. No decision was sent. The original permission prompt remains open.");
      } else {
        console.error(error);
        text("status", "Could not confirm delivery. Check the original permission prompt before trying again.");
      }
      sending = false;
      approveButton.disabled = false;
      denyButton.disabled = false;
    }
  };
  document.getElementById("approve").addEventListener("click", () => submit("approve"));
  document.getElementById("deny").addEventListener("click", () => submit("deny"));
}

// Renders the submitted invocation with its status intact. A truncated or
// missing command line is labelled as such: PAM does not know what sudo will
// finally run, and nothing on this page may present partial context as if it
// were the verified final command.
function formatInvocation(invocation) {
  if (!invocation || typeof invocation.status !== "string") throw new Error("invocation is invalid");
  if (invocation.status === "unavailable") return "unavailable (not captured)";
  if (!Array.isArray(invocation.argv)) throw new Error("invocation argv is invalid");
  const argv = invocation.argv.map(quoteArgument).join("\n");
  const command = typeof invocation.command === "string" ? escapeReview(invocation.command) : "";
  const body = argv || command || "(none)";
  if (invocation.status === "available") return body;
  if (invocation.status === "truncated") {
    const omitted = Number.isInteger(invocation.omitted_args)
      ? ` (+${invocation.omitted_args} more arguments omitted)`
      : " (cut short)";
    return `truncated: ${body}${omitted}`;
  }
  throw new Error("unknown invocation status");
}

async function authentication() {
  await sodium.ready; const id = requestId(); let selected;
  for (const device of await allDevices()) {
    const response = await fetch(`/api/v1/auth/${id}`, { headers: { authorization: `Bearer ${device.apiToken}` } });
    if (response.status === 401) continue; if (!response.ok) throw new Error(`request failed ${response.status}`);
    selected = { device, payload: await response.json() }; break;
  }
  // No hardware credential in this browser profile means no authentication
  // is possible here. Only a WebAuthn or Secure Enclave device may answer
  // this lane, so the honest instruction is to go back to the terminal.
  if (!selected) { text("status", "No enrolled security key in this browser can authenticate this request. Enter your password at the terminal instead."); return; }
  if (!window.PublicKeyCredential || !navigator.credentials) { text("status", "This browser cannot use a security key. Enter your password at the terminal instead."); return; }
  const sealed = selected.payload.sealed; const shared = sodium.crypto_scalarmult(unb64(selected.device.boxSecret), unb64(sealed.ephemeral_pub));
  if (shared.every(value => value === 0)) throw new Error("invalid shared secret");
  const raw = sodium.crypto_aead_chacha20poly1305_ietf_decrypt(null, unb64(sealed.ciphertext), null, unb64(sealed.nonce), shared);
  const request = JSON.parse(dec.decode(raw));
  if (request.version !== 2 || request.type !== "sudo_authentication_request" || request.request_id !== id) throw new Error("authentication request mismatch");
  const acknowledgement = await fetch(`/api/v1/auth/${id}/ack`, { method: "POST", headers: { authorization: `Bearer ${selected.device.apiToken}`, "content-type": "application/json" }, body: JSON.stringify({ type: "alive", version: 1, request_id: id }) });
  if (!acknowledgement.ok) throw new Error(`acknowledgement failed ${acknowledgement.status}`);
  presentAuthentication(request, acknowledgement);
  const headers = { authorization: `Bearer ${selected.device.apiToken}`, "content-type": "application/json" };
  // One action, and it is affirmative. There is no refusal to send: closing
  // the page sends nothing, and the host falls back to a password prompt.
  //
  // A dismissed or timed-out security key prompt is not a refusal either, so
  // it must not consume the operator's only chance to answer: the button is
  // re-armed and the request stays open until it expires on the host. The
  // `sending` flag, not `{ once: true }`, is what keeps two assertions from
  // being in flight at once.
  const button = document.getElementById("authenticate");
  let sending = false;
  button.addEventListener("click", async () => {
    if (sending) return;
    sending = true; button.disabled = true;
    try {
      const challenge = await sha256(AUTH_CHALLENGE_DOMAIN, raw);
      const assertion = await navigator.credentials.get({ publicKey: { challenge, rpId: location.hostname,
        allowCredentials: [{ type: "public-key", id: unb64(selected.device.credentialId) }], userVerification: "required", timeout: 90000 } });
      const body = { version: 2, request_id: id, device_fingerprint: selected.device.fingerprint, credential_id: b64(assertion.rawId),
        authenticator_data: b64(assertion.response.authenticatorData), client_data_json: b64(assertion.response.clientDataJSON), signature: b64(assertion.response.signature) };
      const response = await fetch(`/api/v1/auth/${id}/authenticate-webauthn`, { method: "POST", headers, body: JSON.stringify(body) });
      if (!response.ok) throw new Error(`authentication failed ${response.status}`);
      text("status", "Authentication sent."); document.getElementById("actions").hidden = true;
    } catch (error) {
      console.error(error);
      text("status", "Authentication cancelled. Enter your password at the terminal, or try again.");
      sending = false; button.disabled = false;
    }
  });
}

const WINDOWS_SHELL_BASENAMES = new Set([
  "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
  "mshta.exe", "rundll32.exe", "regsvr32.exe", "wt.exe", "bash.exe", "wsl.exe",
]);

function windowsBasename(path) {
  if (typeof path !== "string") return "";
  const parts = path.split(/[\\/]+/).filter(Boolean);
  return parts.at(-1) || path;
}

function isUacShell(target) {
  if (target.is_shell_or_interpreter) return true;
  const kind = target.request_kind || {};
  const candidates = [
    target.binary?.path,
    kind.kind === "exe" ? kind.application_name : null,
    kind.kind === "com" ? kind.server_binary : null,
    kind.kind === "packaged_app" ? kind.application_name : null,
  ].filter(Boolean);
  return candidates.some(path => WINDOWS_SHELL_BASENAMES.has(windowsBasename(path).toLowerCase()));
}

function isMsiexecBinary(binary) {
  return Boolean(binary?.path && windowsBasename(binary.path).toLowerCase() === "msiexec.exe");
}

function isMsiexecExe(target) {
  const kind = target.request_kind || {};
  if (kind.kind !== "exe") return false;
  return windowsBasename(kind.application_name).toLowerCase() === "msiexec.exe" || isMsiexecBinary(target.binary);
}

function hasMsiTransformsOrPatches(target) {
  const kind = target.request_kind || {};
  if (kind.kind !== "exe" || typeof kind.command_line !== "string") return false;
  if (!isMsiexecExe(target) && !target.msi_package) return false;
  const lower = kind.command_line.toLowerCase();
  return lower.includes("transforms=") ||
    lower.includes("patch=") ||
    lower.includes(".mst") ||
    lower.includes(".msp");
}

function uacPrimaryBinary(target) {
  if (target.msi_package) return target.msi_package;
  if (isMsiexecExe(target) || (target.request_kind?.kind === "msi" && isMsiexecBinary(target.binary))) {
    // Never let msiexec.exe's Microsoft signature mask an uninspected .msi package.
    return null;
  }
  return target.binary || null;
}

function uacEffectiveSignature(target) {
  return uacPrimaryBinary(target)?.signature || { status: "unavailable" };
}

function uacTrustStateLabel(state) {
  if (state === "trusted") return "Trusted";
  if (state === "untrusted") return "Untrusted";
  if (state === "blocked") return "Blocked";
  return "Unknown";
}

function uacPublisherLabel(observed) {
  if (observed.status !== "available") return "Unavailable";
  const sig = uacEffectiveSignature(observed);
  if (sig.status === "verified") return `Verified: ${sig.publisher}`;
  if (sig.status === "unsigned") return "Unsigned";
  if (sig.status === "invalid") return "Invalid signature";
  if (observed.request_kind?.kind === "msi" && observed.request_kind.publisher) {
    return `Unverified claim: ${observed.request_kind.publisher}`;
  }
  return "Unavailable";
}

function uacApplicationLabel(observed) {
  if (observed.status !== "available") return "Unavailable";
  const binName = bin => (bin?.product_name || bin?.file_description || "");
  const kind = observed.request_kind || {};
  if (kind.kind === "exe") {
    if (observed.msi_package) return binName(observed.msi_package) || windowsBasename(observed.msi_package.path);
    return binName(observed.binary) || windowsBasename(kind.application_name);
  }
  if (kind.kind === "msi") {
    return kind.product_name || kind.package_name || binName(observed.msi_package) ||
      windowsBasename(kind.path) || windowsBasename(observed.msi_package?.path) || "MSI installer";
  }
  if (kind.kind === "com") {
    return kind.friendly_name || binName(observed.binary) || windowsBasename(kind.server_binary) || kind.clsid || "COM object";
  }
  if (kind.kind === "active_x") {
    return binName(observed.binary) || windowsBasename(kind.local_install_source) || "ActiveX control";
  }
  if (kind.kind === "packaged_app") {
    return kind.application_name || binName(observed.binary) || kind.package_family_name || "Packaged app";
  }
  return "Unavailable";
}

function uacOriginLabel(observed) {
  if (observed.status !== "available") return "Unavailable";
  const zone = uacPrimaryBinary(observed)?.zone_id;
  if (zone === 0) return "Local (Zone 0)";
  if (zone === 1) return "Local intranet (Zone 1)";
  if (zone === 2) return "Trusted sites (Zone 2)";
  if (zone === 3) return "Internet (Zone 3)";
  if (zone === 4) return "Restricted sites (Zone 4)";
  if (zone != null) return "External / unknown zone";
  if (isMsiexecExe(observed) && !observed.msi_package) return "Unavailable";
  const kind = observed.request_kind?.kind;
  if (kind === "com") return "COM elevation";
  if (kind === "msi") return "MSI installer";
  if (kind === "active_x") return "ActiveX installer";
  if (kind === "packaged_app") return "Packaged app";
  return "Local (no Internet mark)";
}

function buildUacPresentation(request) {
  const { trusted, observed } = request;
  const warnings = [];
  const targetLines = [];
  const techLines = [`Session ID: ${trusted.session_id}`];
  if (trusted.requesting_sid) techLines.push(`Requesting SID: ${escapeReview(trusted.requesting_sid)}`);

  if (observed.status !== "available") {
    warnings.push("Windows did not report the target application — approve only if you initiated this UAC prompt");
    targetLines.push("Unavailable");
    if (observed.reason) {
      targetLines.push(`Reason: ${escapeReview(observed.reason)}`);
      techLines.push(`Unavailable reason: ${escapeReview(observed.reason)}`);
    }
  } else {
    if (isUacShell(observed)) {
      warnings.push("Interactive shell or script host — grants full administrator control");
    }
    if (isMsiexecExe(observed) && !observed.msi_package) {
      warnings.push("Installer package could not be inspected — verify the command line below");
    }
    if (hasMsiTransformsOrPatches(observed)) {
      warnings.push("Installer command specifies transforms or patches — verify the full command line below");
    }
    const isMsiPayload = Boolean(observed.msi_package) || observed.request_kind?.kind === "msi";
    const effectiveSig = uacEffectiveSignature(observed);
    if (effectiveSig.status === "unsigned") {
      warnings.push(isMsiPayload
        ? "Unsigned MSI installer — verify source before approving"
        : "Unsigned application — verify source before approving");
    } else if (effectiveSig.status === "invalid") {
      warnings.push(isMsiPayload
        ? "Invalid MSI installer signature — verify source before approving"
        : "Invalid digital signature — verify source before approving");
    } else if (effectiveSig.status === "verified") {
      if (observed.msi_package && observed.binary?.signature) {
        if (observed.binary.signature.status === "unsigned") {
          warnings.push("Unsigned application — verify source before approving");
        } else if (observed.binary.signature.status === "invalid") {
          warnings.push("Invalid digital signature — verify source before approving");
        }
      }
    } else {
      warnings.push("Digital signature could not be verified — verify source before approving");
    }
    if (observed.trust_state === "untrusted") {
      warnings.push("Windows marked this UAC prompt untrusted");
    } else if (observed.trust_state === "blocked") {
      warnings.push("Windows marked this UAC prompt blocked");
    } else if (observed.trust_state !== "trusted") {
      warnings.push("Windows UAC trust state is unknown");
    }
    const isInternet = (observed.binary?.zone_id != null && observed.binary.zone_id >= 3) ||
      (observed.msi_package?.zone_id != null && observed.msi_package.zone_id >= 3);
    if (isInternet) {
      warnings.push("Downloaded from the Internet — verify the source URL below");
    }

    const kind = observed.request_kind || {};
    if (kind.kind === "exe") {
      targetLines.push(`Executable: ${escapeReview(kind.application_name)}`);
      if (kind.command_line) {
        targetLines.push(`Command line: ${escapeReview(kind.command_line)}`);
      }
      if (kind.dll_param) targetLines.push(`DLL parameter: ${escapeReview(kind.dll_param)}`);
    } else if (kind.kind === "msi") {
      targetLines.push(escapeReview(kind.path || kind.package_name || kind.product_name || "MSI installer"));
      if (kind.product_name) {
        targetLines.push(`Product: ${escapeReview(kind.product_name)}${kind.version ? ` (${escapeReview(kind.version)})` : ""}`);
      }
      if (kind.action) targetLines.push(`MSI action: ${escapeReview(kind.action)}`);
      if (kind.publisher) {
        targetLines.push(effectiveSig.status === "verified"
          ? `MSI publisher: ${escapeReview(kind.publisher)}`
          : `MSI publisher: Unverified claim: ${escapeReview(kind.publisher)}`);
      }
    } else if (kind.kind === "com") {
      targetLines.push(`COM CLSID ${escapeReview(kind.clsid)}`);
      if (kind.friendly_name) targetLines.push(`Object: ${escapeReview(kind.friendly_name)}`);
      if (kind.server_binary) targetLines.push(`Server binary: ${escapeReview(kind.server_binary)}`);
      if (kind.requestor) targetLines.push(`Requestor: ${escapeReview(kind.requestor)}`);
    } else if (kind.kind === "active_x") {
      targetLines.push("ActiveX control installation");
      if (kind.local_install_source) targetLines.push(`Install source: ${escapeReview(kind.local_install_source)}`);
    } else if (kind.kind === "packaged_app") {
      if (kind.application_name) {
        targetLines.push(`Executable: ${escapeReview(kind.application_name)}`);
      } else if (!kind.command_line && !kind.package_family_name) {
        targetLines.push("Packaged app");
      }
      if (kind.command_line) {
        targetLines.push(`Command line: ${escapeReview(kind.command_line)}`);
      }
      if (kind.package_family_name) targetLines.push(`Package: ${escapeReview(kind.package_family_name)}`);
      if (kind.application_id) targetLines.push(`Application ID: ${escapeReview(kind.application_id)}`);
    }

    techLines.push(`UAC trust state: ${uacTrustStateLabel(observed.trust_state)}`);

    if (observed.binary) {
      const bin = observed.binary;
      if (bin.sha256) techLines.push(`SHA-256: ${escapeReview(bin.sha256)}`);
      if (bin.signature?.status === "verified") {
        if (bin.signature.issuer) techLines.push(`Signature issuer: ${escapeReview(bin.signature.issuer)}`);
        if (bin.signature.thumbprint) techLines.push(`Signature thumbprint: ${escapeReview(bin.signature.thumbprint)}`);
      } else if (bin.signature?.status === "invalid") {
        techLines.push(`Signature error: ${escapeReview(bin.signature.reason)}`);
      }
      if (bin.host_url) techLines.push(`Download URL: ${escapeReview(bin.host_url)}`);
      if (bin.referrer_url) techLines.push(`Referrer URL: ${escapeReview(bin.referrer_url)}`);
    }
    if (Array.isArray(observed.caller_chain) && observed.caller_chain.length > 0) {
      const chain = observed.caller_chain
        .map(entry => `${escapeReview(windowsBasename(entry.image))} (${entry.pid})`)
        .join("  →  ");
      techLines.push(`Caller chain: ${chain}`);
    }
    if (observed.msi_package) {
      const msi = observed.msi_package;
      let sig = "Unavailable";
      if (msi.signature?.status === "verified") sig = `Verified: ${escapeReview(msi.signature.publisher)}`;
      else if (msi.signature?.status === "unsigned") sig = "Unsigned";
      else if (msi.signature?.status === "invalid") sig = `Invalid (${escapeReview(msi.signature.reason)})`;
      techLines.push(`MSI package: ${escapeReview(msi.path)} (${sig})`);
      if (msi.sha256) techLines.push(`MSI SHA-256: ${escapeReview(msi.sha256)}`);
      if (msi.host_url) techLines.push(`MSI Download URL: ${escapeReview(msi.host_url)}`);
      if (msi.referrer_url) techLines.push(`MSI Referrer URL: ${escapeReview(msi.referrer_url)}`);
    }
  }

  const warningText = warnings.join(". ");
  const positiveShield = !warningText &&
    !hasHiddenChars(request) &&
    observed.status === "available" &&
    uacEffectiveSignature(observed).status === "verified" &&
    observed.trust_state === "trusted";

  return {
    warnings,
    warningText,
    targetLines,
    techLines,
    publisher: uacPublisherLabel(observed),
    application: uacApplicationLabel(observed),
    origin: uacOriginLabel(observed),
    positiveShield,
  };
}

function presentUac(request, acknowledgement) {
  const { trusted } = request;
  reviewTitle("Approve Windows UAC", trusted.host);
  const view = buildUacPresentation(request);

  const requester = trusted.requesting_user
    ? (trusted.requesting_sid ? `${trusted.requesting_user} (${trusted.requesting_sid})` : trusted.requesting_user)
    : (trusted.requesting_sid ? `Session ${trusted.session_id} (${trusted.requesting_sid})` : `Session ${trusted.session_id}`);
  review("uac-requester", requester);
  review("uac-target-admin", `${trusted.target_admin_account} (Administrator)`);
  review("uac-publisher", view.publisher);
  review("uac-application", view.application);
  review("uac-origin", view.origin);
  review("uac-prompt", trusted.secure_desktop ? "Secure desktop" : "Standard desktop");
  reviewLines("uac-target", view.targetLines.join("\n"));
  reviewLines("uac-technical", view.techLines.join("\n"));

  setHidden(document.getElementById("shield-icon"), !view.positiveShield);
  setHidden(document.getElementById("warn-shield-icon"), view.positiveShield);
  showReview(request, acknowledgement, view.warningText);
}

async function uacApproval() {
  await sodium.ready;
  const id = requestId();
  let selected;
  for (const device of await allDevices()) {
    const response = await fetch(`/api/v1/uac/${id}`, {
      headers: { authorization: `Bearer ${device.apiToken}` },
      cache: "no-store",
    });
    if (response.status === 401) continue;
    if (!response.ok) throw new Error(`UAC request failed ${response.status}`);
    selected = { device, payload: await response.json() };
    break;
  }
  if (!selected) {
    text("status", "No enrolled security key in this browser can approve this Windows UAC request.");
    return;
  }
  const sealed = selected.payload.sealed;
  const shared = sodium.crypto_scalarmult(unb64(selected.device.boxSecret), unb64(sealed.ephemeral_pub));
  if (shared.every(value => value === 0)) throw new Error("invalid shared secret");
  const raw = sodium.crypto_aead_chacha20poly1305_ietf_decrypt(
    null, unb64(sealed.ciphertext), null, unb64(sealed.nonce), shared,
  );
  const request = JSON.parse(dec.decode(raw));
  if (request.version !== UAC_WIRE_VERSION || request.type !== "windows_uac_elevation_request" ||
      request.request_id !== id || !request.trusted || !request.observed) {
    throw new Error("Windows UAC request mismatch");
  }
  const headers = {
    authorization: `Bearer ${selected.device.apiToken}`,
    "content-type": "application/json",
  };
  const acknowledgement = await fetch(`/api/v1/uac/${id}/ack`, {
    method: "POST",
    headers,
    body: JSON.stringify({ type: "alive", version: 1, request_id: id }),
  });
  if (!acknowledgement.ok) throw new Error(`UAC acknowledgement failed ${acknowledgement.status}`);
  presentUac(request, acknowledgement);

  const approveButton = document.getElementById("approve");
  const denyButton = document.getElementById("deny");
  let sending = false;

  approveButton.addEventListener("click", async () => {
    if (sending) return;
    if (!window.PublicKeyCredential || !navigator.credentials) {
      text("status", "This browser cannot use a passkey to approve this Windows UAC request.");
      return;
    }
    sending = true;
    approveButton.disabled = denyButton.disabled = true;
    try {
      const challenge = await uacApproveChallenge(raw);
      const assertion = await navigator.credentials.get({
        publicKey: {
          challenge,
          rpId: location.hostname,
          allowCredentials: [{ type: "public-key", id: unb64(selected.device.credentialId) }],
          userVerification: "required",
          timeout: 90000,
        },
      });
      const body = {
        type: "windows_uac_approve_webauthn",
        version: UAC_WIRE_VERSION,
        request_id: id,
        device_fingerprint: selected.device.fingerprint,
        credential_id: b64(assertion.rawId),
        authenticator_data: b64(assertion.response.authenticatorData),
        client_data_json: b64(assertion.response.clientDataJSON),
        signature: b64(assertion.response.signature),
      };
      const response = await fetch(`/api/v1/uac/${id}/approve-webauthn`, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
      });
      if (!response.ok) throw new Error(`UAC approval failed ${response.status}`);
      text("status", "Approval sent.");
      document.getElementById("actions").hidden = true;
    } catch (error) {
      console.error(error);
      text("status", error?.name === "NotAllowedError" || error?.name === "AbortError"
        ? "Passkey cancelled. No decision was sent. Try again or close this page."
        : "Could not confirm delivery. Check Windows UAC before trying again.");
      sending = false;
      approveButton.disabled = denyButton.disabled = false;
    }
  });

  denyButton.addEventListener("click", async () => {
    if (sending) return;
    sending = true;
    approveButton.disabled = denyButton.disabled = true;
    try {
      const denyKey = await deriveUacDenyKey(shared);
      const mac = await uacDenyMac(denyKey, raw, id, selected.device.fingerprint);
      const body = {
        type: "windows_uac_deny",
        version: UAC_WIRE_VERSION,
        request_id: id,
        device_fingerprint: selected.device.fingerprint,
        mac: b64(mac),
      };
      const response = await fetch(`/api/v1/uac/${id}/deny`, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
      });
      if (!response.ok) throw new Error(`UAC denial failed ${response.status}`);
      text("status", "Denied.");
      document.getElementById("actions").hidden = true;
    } catch (error) {
      console.error(error);
      text("status", "Could not confirm delivery. Check Windows UAC before trying again.");
      sending = false;
      approveButton.disabled = denyButton.disabled = false;
    }
  });
}

// Keep the formatter available to the small, DOM-free unit test as well as
// the page. The approval flow still starts only in a browser document.
if (typeof globalThis !== "undefined") {
  globalThis.OshiokiApprovalReview = {
    escapeReview, formatEnvironment, quoteReviewString, formatInvocation,
    commandVersion, validateCommandRequest, executionDetails, formatEditEditor,
    uacApproveChallenge, deriveUacDenyKey, uacDenyMac, validatePending, pendingKinds,
    isUacShell, uacEffectiveSignature, uacTrustStateLabel, uacPublisherLabel,
    uacApplicationLabel, uacOriginLabel, buildUacPresentation,
  };
  globalThis.OshiokiPush = {
    parseEnrollmentUrl, pushSupport, pushSubscriptionRequest, pushStatusText,
    deviceByFingerprint, getSetting, setSetting, createPushBinding, savePushRegistration, syncOwnedPushSubscription, enablePushForDevice,
  };
}
if (typeof document !== "undefined" && document.body) {
  const page = document.body.dataset.page;
  let flow;
  if (page !== "setup") initializePushPage();
  if (page === "setup") flow = setupPage();
  else if (page === "enroll") flow = enrollment();
  else if (page === "auth") flow = authentication();
  else if (page === "tool") flow = toolApproval();
  else if (page === "uac") flow = uacApproval();
  else flow = approval();
  flow?.catch(failure);
}
