import { errorState, idleState, tabStorageKey } from "./lib/classify.js";

const headline = document.querySelector("#headline");
const host = document.querySelector("#host");
const mark = document.querySelector("#mark");
const groupBlock = document.querySelector("#group-block");
const kicker = document.querySelector("#kicker");
const group = document.querySelector("#group");
const detail = document.querySelector("#detail");
const summary = document.querySelector("#summary");
const warning = document.querySelector("#warning");
const facts = document.querySelector("#facts");
const signature = document.querySelector("#signature");
const scope = document.querySelector("#scope");
const checked = document.querySelector("#checked");
const recheck = document.querySelector("#recheck");
const auto = document.querySelector("#auto");
const fine = document.querySelector("#fine");
const banner = document.querySelector("#banner");

let tabId = null;
let prefs = { autoCheck: true, debugCanceled: false };

init().catch((error) => {
  render(errorState("", error?.message || "The checker failed to open."));
});

recheck.addEventListener("click", async () => {
  if (recheck.disabled || tabId == null) return;
  recheck.disabled = true;
  recheck.textContent = "Checking…";
  try {
    const response = await chrome.runtime.sendMessage({ type: "recheck", tabId });
    if (response?.state) render(response.state);
    else render(errorState("", response?.error || "The check failed."));
  } catch (error) {
    render(errorState("", error?.message || "The checker isn't running. Reload the extension."));
  }
});

auto.addEventListener("change", async () => {
  const enabled = auto.checked;
  applyPrefs({ autoCheck: enabled, debugCanceled: false });
  try {
    const response = await chrome.runtime.sendMessage({ type: "set-auto", tabId, enabled });
    if (response?.state) render(response.state);
  } catch (error) {
    render(errorState("", error?.message || "Couldn't update the setting."));
  }
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "session" && tabId != null && changes[tabStorageKey(tabId)]?.newValue) {
    render(changes[tabStorageKey(tabId)].newValue);
  }
  if (area === "local") {
    applyPrefs({
      autoCheck: changes.autoCheck ? changes.autoCheck.newValue !== false : prefs.autoCheck,
      debugCanceled: changes.debugCanceled ? Boolean(changes.debugCanceled.newValue) : prefs.debugCanceled,
    });
  }
});

async function init() {
  const storedPrefs = await chrome.storage.local.get({ autoCheck: true, debugCanceled: false });
  applyPrefs({
    autoCheck: storedPrefs.autoCheck !== false,
    debugCanceled: Boolean(storedPrefs.debugCanceled),
  });

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  tabId = tab?.id ?? null;
  const url = tab?.url || "";
  if (tabId == null) {
    render(idleState(url));
    recheck.disabled = true;
    return;
  }

  const stored = await chrome.storage.session.get(tabStorageKey(tabId));
  render(stored[tabStorageKey(tabId)] || idleState(url));

  const response = await chrome.runtime.sendMessage({ type: "ensure", tabId });
  if (response?.state) render(response.state);
  else if (response?.error) render(errorState(url, response.error));
}

function applyPrefs(next) {
  prefs = { ...prefs, ...next };
  auto.checked = prefs.autoCheck !== false;
  const blocked = prefs.debugCanceled && prefs.autoCheck === false;
  banner.hidden = !blocked;
  banner.textContent = blocked
    ? "Automatic checks are off because the debugging notice was closed."
    : "";
  fine.textContent = prefs.autoCheck === false
    ? "Automatic checks are off. Use the button to read this page."
    : "Each site is checked once per browser session. Chrome shows a short debugging notice while it reads the handshake.";
}

function render(state) {
  const status = state?.status || "idle";
  document.body.dataset.status = status;
  mark.dataset.kind = markKind(status);
  headline.textContent = state?.headline || "Post-Quantum Check";
  host.textContent = state?.hostname || "";
  host.hidden = !state?.hostname;
  summary.textContent = state?.summary || "";

  const hasGroup = Boolean(state?.group);
  groupBlock.hidden = !hasGroup;
  kicker.textContent = state?.groupLabel || "Key exchange group";
  group.textContent = state?.group || "";
  detail.textContent = state?.groupDetail || "";
  detail.hidden = !state?.groupDetail;

  const warnings = state?.warnings || [];
  warning.hidden = warnings.length === 0;
  warning.textContent = warnings.join(" ");

  fillFacts(state);
  setText(signature, state?.signatureNote);
  setText(scope, state?.scopeNote);
  checked.textContent = state?.checkedAt ? `Checked ${formatTime(state.checkedAt)}` : "";

  const busy = status === "checking";
  recheck.disabled = busy || tabId == null;
  recheck.textContent = busy ? "Checking…" : state?.checkedAt ? "Check again" : "Check this page";
}

function fillFacts(state) {
  facts.replaceChildren();
  const rows = [
    ["Protocol", state?.protocol],
    ["Cipher", state?.cipher],
    ["Certificate", state?.subject],
    ["Issuer", state?.issuer],
    ["Signature", state?.signatureName],
    ["Valid", formatRange(state?.validFrom, state?.validTo)],
  ];
  let visible = 0;
  for (const [label, value] of rows) {
    if (!value) continue;
    visible += 1;
    const term = document.createElement("dt");
    term.textContent = label;
    const description = document.createElement("dd");
    description.textContent = value;
    facts.append(term, description);
  }
  facts.hidden = visible === 0;
}

function setText(node, value) {
  node.hidden = !value;
  node.textContent = value || "";
}

function markKind(status) {
  if (status === "pq") return "pq";
  if (status === "classical" || status === "insecure") return "no";
  return "idle";
}

function formatTime(ms) {
  return new Date(ms).toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" });
}

function formatRange(from, to) {
  if (!from && !to) return "";
  if (from && to) return `${formatDay(from)} – ${formatDay(to)}`;
  if (to) return `Until ${formatDay(to)}`;
  return `From ${formatDay(from)}`;
}

function formatDay(ms) {
  return new Date(ms).toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}
