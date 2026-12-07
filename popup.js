import { errorState, idleState, tabStorageKey } from "./lib/classify.js";

const headline = document.querySelector("#headline");
const host = document.querySelector("#host");
const mark = document.querySelector("#mark");
const summary = document.querySelector("#summary");
const verdicts = document.querySelector("#verdicts");
const warning = document.querySelector("#warning");
const tech = document.querySelector("#tech");
const techBody = document.querySelector("#tech-body");
const scope = document.querySelector("#scope");
const checked = document.querySelector("#checked");
const recheck = document.querySelector("#recheck");
const auto = document.querySelector("#auto");
const fine = document.querySelector("#fine");
const banner = document.querySelector("#banner");
const help = document.querySelector("#help");
const helpPanel = document.querySelector("#pqc-help");

let tabId = null;
let prefs = { autoCheck: true, debugCanceled: false };
let helpHideTimer = 0;

help.addEventListener("mouseenter", showHelp);
help.addEventListener("focus", showHelp);
help.addEventListener("mouseleave", scheduleHideHelp);
help.addEventListener("blur", scheduleHideHelp);
helpPanel.addEventListener("mouseenter", showHelp);
helpPanel.addEventListener("mouseleave", scheduleHideHelp);
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") hideHelp();
});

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
    ? "Automatic checks are off because the debugging notice was closed. Turn Automatic back on to resume."
    : "";
  const automatic = prefs.autoCheck !== false;
  fine.hidden = false;
  fine.textContent = automatic
    ? "Each site is checked once per browser session. Chrome shows a short debugging notice while it reads the connection."
    : "Automatic checks are off. Use the button to read this page.";
}

function showHelp() {
  window.clearTimeout(helpHideTimer);
  helpPanel.hidden = false;
  help.setAttribute("aria-expanded", "true");
}

function scheduleHideHelp() {
  window.clearTimeout(helpHideTimer);
  helpHideTimer = window.setTimeout(hideHelp, 150);
}

function hideHelp() {
  helpPanel.hidden = true;
  help.setAttribute("aria-expanded", "false");
}

function render(state) {
  const status = state?.status || "idle";
  const techOpen = tech.open;
  document.body.dataset.status = status;
  mark.dataset.kind = markKind(status);
  headline.textContent = state?.headline || "Post-Quantum Check";
  host.textContent = state?.hostname || "";
  host.hidden = !state?.hostname;
  setText(summary, state?.summary);

  fillVerdicts(state?.cards);
  const warnings = state?.warnings || [];
  warning.hidden = warnings.length === 0;
  warning.textContent = warnings.join(" ");

  fillTechnical(state);
  tech.open = techOpen;
  setText(scope, state?.scopeNote);
  checked.textContent = state?.checkedAt ? `Checked ${formatTime(state.checkedAt)}` : "";

  const busy = status === "checking";
  recheck.disabled = busy || tabId == null;
  recheck.textContent = busy ? "Checking…" : state?.checkedAt ? "Check again" : "Check this page";
}

function fillVerdicts(cards) {
  verdicts.replaceChildren();
  const list = Array.isArray(cards) ? cards.filter((card) => card?.label && card?.verdict) : [];
  verdicts.hidden = list.length === 0;
  for (const card of list) {
    const article = document.createElement("article");
    article.className = "verdict";
    article.dataset.tone = card.tone || "wait";
    const top = document.createElement("div");
    top.className = "verdict-top";
    const title = document.createElement("h2");
    title.textContent = card.label;
    const pill = document.createElement("p");
    pill.className = "pill";
    pill.textContent = card.verdict;
    top.append(title, pill);
    const detail = document.createElement("p");
    detail.className = "detail";
    detail.textContent = card.detail || "";
    article.append(top);
    if (card.detail) article.append(detail);
    verdicts.append(article);
  }
}

function fillTechnical(state) {
  techBody.replaceChildren();
  const rows = [
    ["Protocol", state?.protocol],
    ["Cipher", state?.cipher],
    ["Certificate", state?.subject],
    ["Issuer", state?.issuer],
    ["Signature", state?.signatureName],
    ["Valid", formatRange(state?.validFrom, state?.validTo)],
  ].filter(([, value]) => value);

  if (!state?.group && rows.length === 0) {
    tech.hidden = true;
    return;
  }
  tech.hidden = false;

  if (state?.group) {
    const kicker = document.createElement("p");
    kicker.className = "kicker";
    kicker.textContent = state.groupLabel || "Key exchange";
    const group = document.createElement("p");
    group.className = "group";
    group.textContent = state.group;
    techBody.append(kicker, group);
    if (state.groupDetail) {
      const detail = document.createElement("p");
      detail.className = "tech-note";
      detail.textContent = state.groupDetail;
      techBody.append(detail);
    }
  }

  if (state?.cipher) {
    const note = document.createElement("p");
    note.className = "tech-note";
    note.textContent = "A quantum computer does not break the cipher. It would have to recover the session key first.";
    techBody.append(note);
  }

  if (rows.length === 0) return;
  const list = document.createElement("dl");
  for (const [label, value] of rows) {
    const term = document.createElement("dt");
    term.textContent = label;
    const description = document.createElement("dd");
    description.textContent = value;
    list.append(term, description);
  }
  techBody.append(list);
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
