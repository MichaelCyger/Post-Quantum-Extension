// Chrome does not expose the negotiated TLS group to ordinary extension APIs.
// Extensions can read it from Network.responseReceived securityDetails, the same
// key-exchange group shown in the Security panel. Attaching briefly shows
// Chrome's debugging notice, then the debugger detaches.

import { signatureFromScheme } from "./lib/cert.js";
import {
  checkingState,
  classify,
  errorState,
  explainDebuggerError,
  forUrl,
  idleState,
  isCacheable,
  originOf,
  originStorageKey,
  tabStorageKey,
} from "./lib/classify.js";

const PROTOCOL_VERSION = "1.3";
const ICONS = {
  16: "icons/icon16.png",
  32: "icons/icon32.png",
  48: "icons/icon48.png",
  128: "icons/icon128.png",
};

const CANCEL_SUMMARY = "The debugging notice was closed before the handshake could be read.";

const lanes = new Map();
const selfDetach = new Set();
const detachReasons = new Map();
const iconCache = new Map();

chrome.runtime.onInstalled.addListener(() => {
  void checkOpenTabs();
});

chrome.runtime.onStartup.addListener(() => {
  void checkOpenTabs();
});

chrome.webNavigation.onCommitted.addListener((details) => {
  if (!isMainDocument(details)) return;
  void navigationStarted(details.tabId, details.url);
});

chrome.webNavigation.onCompleted.addListener((details) => {
  if (!isMainDocument(details)) return;
  void navigationFinished(details.tabId);
});

chrome.webNavigation.onErrorOccurred.addListener((details) => {
  if (!isMainDocument(details)) return;
  void navigationFinished(details.tabId);
});

chrome.tabs.onActivated.addListener(({ tabId }) => {
  void tabActivated(tabId);
});

chrome.tabs.onRemoved.addListener((tabId) => {
  lanes.delete(tabId);
  void chrome.storage.session.remove(tabStorageKey(tabId));
});

chrome.debugger.onDetach.addListener((source, reason) => {
  const tabId = source.tabId;
  if (typeof tabId !== "number") return;
  detachReasons.set(tabId, reason || "");
  if (selfDetach.has(tabId) || reason !== "canceled_by_user") return;
  void debuggingCanceled(tabId);
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  handleMessage(message)
    .then(sendResponse)
    .catch((error) => sendResponse({ error: error?.message || String(error) }));
  return true;
});

async function handleMessage(message) {
  const tabId = message?.tabId;
  if (message?.type === "ensure") return { state: await ensure(tabId) };
  if (message?.type === "recheck") return { state: await requestCheck(tabId, { force: true }) };
  if (message?.type === "set-auto") {
    return { state: await setAuto(Boolean(message.enabled), tabId) };
  }
  return { error: "Unknown message" };
}

async function ensure(tabId) {
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  if (!tab) return idleState("");
  if (!(await autoEnabled())) return (await readTab(tabId)) || idleState(tab.url || "");
  return requestCheck(tabId);
}

async function setAuto(enabled, tabId) {
  await chrome.storage.local.set({ autoCheck: enabled, debugCanceled: false });
  if (!enabled || tabId == null) return readTab(tabId);
  return requestCheck(tabId, { force: true });
}

async function checkOpenTabs() {
  if (!(await autoEnabled())) return;
  const tabs = await chrome.tabs.query({ active: true });
  await Promise.all(tabs.filter((tab) => tab.id != null).map((tab) => requestCheck(tab.id)));
}

async function navigationStarted(tabId, reportedUrl) {
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  const url = tab?.url || reportedUrl || "";
  if (!tab?.active || !(await autoEnabled())) {
    await clearPresentation(tabId);
    return;
  }
  const cached = await readOrigin(url);
  if (cached) {
    await publish(tabId, forUrl(cached, url));
    return;
  }
  if (!originOf(url)) {
    await publish(tabId, classify({ url }));
    return;
  }
  await publish(tabId, checkingState(url));
}

async function navigationFinished(tabId) {
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  if (!tab?.active || !(await autoEnabled())) return;
  await requestCheck(tabId);
}

async function tabActivated(tabId) {
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  if (!tab) return;
  const url = tab.url || "";
  if (!(await autoEnabled())) {
    const existing = await readTab(tabId);
    if (existing && existing.url === url) await applyPresentation(tabId, existing);
    else await clearPresentation(tabId);
    return;
  }
  const existing = await readTab(tabId);
  if (existing && existing.url === url && (isCacheable(existing) || existing.status === "error" || existing.status === "unavailable")) {
    await applyPresentation(tabId, existing);
    return;
  }
  const cached = await readOrigin(url);
  if (cached) {
    await publish(tabId, forUrl(cached, url));
    return;
  }
  await requestCheck(tabId);
}

function requestCheck(tabId, options = {}) {
  let lane = lanes.get(tabId);
  if (!lane) {
    lane = { running: false, pending: [] };
    lanes.set(tabId, lane);
  }
  const job = { force: Boolean(options.force) };
  const promise = new Promise((resolve) => {
    job.resolve = resolve;
  });
  lane.pending.push(job);
  if (!lane.running) void pump(tabId);
  return promise;
}

async function pump(tabId) {
  const lane = lanes.get(tabId);
  if (!lane) return;
  lane.running = true;
  try {
    while (lane.pending.length) {
      const batch = lane.pending.splice(0, lane.pending.length);
      const force = batch.some((job) => job.force);
      let result = null;
      try {
        result = await performCheck(tabId, { force });
      } catch (error) {
        console.error("Post-Quantum Check failed", error);
        result = errorState("", explainDebuggerError(error?.message));
      }
      for (const job of batch) job.resolve(result);
    }
  } finally {
    lane.running = false;
    if (lane.pending.length) void pump(tabId);
    else if (lanes.get(tabId) === lane) lanes.delete(tabId);
  }
}

async function performCheck(tabId, { force }) {
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  if (!tab) return null;
  const url = tab.url || "";
  if (!force) {
    const cached = await readOrigin(url);
    if (cached) {
      const state = forUrl(cached, url);
      await publish(tabId, state);
      return state;
    }
  }
  const state = await inspectTab(tabId, url);
  if (isCacheable(state)) await writeOrigin(url, state);
  await publish(tabId, state);
  return state;
}

async function inspectTab(tabId, url) {
  if (!/^https:\/\//i.test(url)) return classify({ url, securityState: /^http:\/\//i.test(url) ? "insecure" : "" });
  try {
    const details = await readSecurity(tabId);
    const latest = await chrome.tabs.get(tabId).catch(() => null);
    const finalUrl = latest?.url || url;
    if (/^http:\/\//i.test(finalUrl) && !details) {
      return classify({ url: finalUrl, securityState: "insecure" });
    }
    return classify(securityInput(finalUrl, details));
  } catch (error) {
    if ((await detachReasonFor(tabId)) === "canceled_by_user") return errorState(url, CANCEL_SUMMARY);
    console.error("Post-Quantum Check failed", error);
    return errorState(url, explainDebuggerError(error?.message || String(error)));
  }
}

function securityInput(url, details) {
  return {
    url,
    protocol: details?.protocol,
    keyExchange: details?.keyExchange,
    keyExchangeGroup: details?.keyExchangeGroup,
    cipher: details?.cipher,
    subjectName: details?.subjectName,
    issuer: details?.issuer,
    validFrom: details?.validFrom,
    validTo: details?.validTo,
    encryptedClientHello: details?.encryptedClientHello,
    signature: signatureFromScheme(details?.serverSignatureAlgorithm),
  };
}

async function readSecurity(tabId) {
  detachReasons.delete(tabId);
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  await chrome.debugger.attach({ tabId }, PROTOCOL_VERSION);
  const wait = waitForSecurityDetails(tabId, tab?.url || "");
  try {
    await chrome.debugger.sendCommand({ tabId }, "Network.enable", {});
    // The original document response already happened. A favicon request on the
    // same origin exposes that connection's handshake without replaying the page.
    await chrome.debugger.sendCommand({ tabId }, "Runtime.evaluate", {
      expression: "fetch(new URL('/favicon.ico', location.origin),{cache:'no-store',credentials:'omit',redirect:'manual'}).catch(()=>{})",
    }).catch(() => {});
    return await wait.promise;
  } finally {
    wait.cancel();
    await detachQuiet(tabId);
  }
}

function waitForSecurityDetails(tabId, pageUrl) {
  let settled = false;
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  promise.catch(() => {});
  let fallback = null;
  let grace = null;

  function finish(ok, value) {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
    if (grace) clearTimeout(grace);
    chrome.debugger.onEvent.removeListener(onEvent);
    if (ok) resolve(value);
    else reject(value);
  }

  function onEvent(source, method, params) {
    if (source.tabId !== tabId || method !== "Network.responseReceived") return;
    const details = params.response?.securityDetails;
    if (!details || !(details.keyExchangeGroup || details.keyExchange || details.protocol)) return;
    const responseUrl = params.response?.url || "";
    if (pageUrl && !sameOrigin(responseUrl, pageUrl)) return;
    fallback = details;
    if (!pageUrl || samePath(responseUrl, pageUrl)) {
      finish(true, details);
      return;
    }
    if (!grace) grace = setTimeout(() => finish(true, fallback), 800);
  }

  const timer = setTimeout(() => {
    if (fallback) finish(true, fallback);
    else finish(false, new Error("Timed out waiting for security details"));
  }, 4000);
  chrome.debugger.onEvent.addListener(onEvent);
  return {
    promise,
    cancel() {
      finish(false, new Error("canceled"));
    },
  };
}

function sameOrigin(left, right) {
  try {
    return new URL(left).origin === new URL(right).origin;
  } catch {
    return false;
  }
}

function samePath(left, right) {
  try {
    const a = new URL(left);
    const b = new URL(right);
    return a.origin === b.origin && a.pathname === b.pathname;
  } catch {
    return false;
  }
}

async function detachQuiet(tabId) {
  selfDetach.add(tabId);
  try {
    await chrome.debugger.detach({ tabId });
  } catch {
    // Already detached, or the tab closed.
  }
  setTimeout(() => selfDetach.delete(tabId), 1000);
}

async function debuggingCanceled(tabId) {
  await chrome.storage.local.set({ autoCheck: false, debugCanceled: true });
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  await publish(tabId, errorState(tab?.url || "", CANCEL_SUMMARY));
}

function detachReasonFor(tabId) {
  if (detachReasons.has(tabId)) return Promise.resolve(detachReasons.get(tabId));
  return new Promise((resolve) => {
    const started = Date.now();
    const timer = setInterval(() => {
      if (detachReasons.has(tabId) || Date.now() - started > 200) {
        clearInterval(timer);
        resolve(detachReasons.get(tabId) || "");
      }
    }, 20);
  });
}

async function publish(tabId, state) {
  await writeTab(tabId, state);
  await applyPresentation(tabId, state);
}

async function autoEnabled() {
  const stored = await chrome.storage.local.get({ autoCheck: true });
  return stored.autoCheck !== false;
}

async function readTab(tabId) {
  const key = tabStorageKey(tabId);
  const stored = await chrome.storage.session.get(key);
  return stored[key] || null;
}

async function writeTab(tabId, state) {
  await chrome.storage.session.set({ [tabStorageKey(tabId)]: state });
}

async function readOrigin(url) {
  const origin = originOf(url);
  if (!origin) return null;
  const key = originStorageKey(origin);
  const stored = await chrome.storage.session.get(key);
  return isCacheable(stored[key]) ? stored[key] : null;
}

async function writeOrigin(url, state) {
  const origin = originOf(url);
  if (!origin || !isCacheable(state)) return;
  await chrome.storage.session.set({ [originStorageKey(origin)]: state });
}

function isMainDocument(details) {
  return details.frameId === 0 && (!details.documentLifecycle || details.documentLifecycle === "active");
}

async function applyPresentation(tabId, state) {
  const view = viewFor(state);
  await chrome.action.setBadgeText({ tabId, text: view.badge });
  await chrome.action.setBadgeBackgroundColor({ tabId, color: view.color });
  try {
    await chrome.action.setBadgeTextColor({ tabId, color: "#FFFFFF" });
  } catch {
    // Older Chrome builds omit this method. The badge background still carries the color.
  }
  await chrome.action.setTitle({ tabId, title: view.title });
  try {
    if (view.icon === "default") await chrome.action.setIcon({ tabId, path: ICONS });
    else await chrome.action.setIcon({ tabId, imageData: iconsFor(view.icon) });
  } catch {
    // The text badge remains the status if the icon cannot be drawn.
  }
}

async function clearPresentation(tabId) {
  await chrome.action.setBadgeText({ tabId, text: "" });
  await chrome.action.setTitle({ tabId, title: "Post-Quantum Check" });
  try {
    await chrome.action.setIcon({ tabId, path: ICONS });
  } catch {
    // Ignore icon reset failures.
  }
}

function viewFor(state) {
  switch (state?.status) {
    case "pq":
      return {
        badge: "PQ",
        color: "#0B7A43",
        title: state.group ? `Post-quantum key exchange: ${state.group}` : "Post-quantum key exchange",
        icon: "pq",
      };
    case "classical":
      return {
        badge: "NO",
        color: "#C5221F",
        title: state.group ? `Not post-quantum: ${state.group}` : "Not post-quantum",
        icon: "no",
      };
    case "insecure":
      return { badge: "NO", color: "#C5221F", title: "Not encrypted", icon: "no" };
    case "checking":
      return { badge: "…", color: "#5F6368", title: "Checking key exchange", icon: "checking" };
    case "unknown":
    case "error":
      return {
        badge: "?",
        color: "#8A5A00",
        title: state.headline || "Key exchange unknown",
        icon: "neutral",
      };
    default:
      return { badge: "", color: "#5F6368", title: "Post-Quantum Check", icon: "default" };
  }
}

function iconsFor(kind) {
  if (!iconCache.has(kind)) {
    const imageData = {};
    for (const size of [16, 32, 48]) imageData[size] = drawIcon(size, kind);
    iconCache.set(kind, imageData);
  }
  return iconCache.get(kind);
}

function drawIcon(size, kind) {
  const canvas = new OffscreenCanvas(size, size);
  const context = canvas.getContext("2d");
  const center = size / 2;
  context.clearRect(0, 0, size, size);
  if (kind === "pq") {
    context.fillStyle = "#0B7A43";
    context.beginPath();
    context.arc(center, center, size * 0.46, 0, Math.PI * 2);
    context.fill();
    context.strokeStyle = "#FFFFFF";
    context.lineWidth = Math.max(1.6, size * 0.12);
    context.lineCap = "round";
    context.lineJoin = "round";
    context.beginPath();
    context.moveTo(size * 0.28, size * 0.52);
    context.lineTo(size * 0.44, size * 0.68);
    context.lineTo(size * 0.74, size * 0.36);
    context.stroke();
  } else if (kind === "no") {
    context.strokeStyle = "#C5221F";
    context.lineWidth = Math.max(1.7, size * 0.14);
    context.beginPath();
    context.arc(center, center, size * 0.32, 0, Math.PI * 2);
    context.stroke();
  } else {
    context.strokeStyle = "#5F6368";
    context.lineWidth = Math.max(1.6, size * 0.12);
    context.beginPath();
    context.arc(center, center, size * 0.32, -Math.PI / 2, Math.PI * 1.2);
    context.stroke();
  }
  return context.getImageData(0, 0, size, size);
}
