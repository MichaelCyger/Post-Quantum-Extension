const PQ_PATTERN = /ml-?kem|kyber|cecpq/i;

const GROUP_DETAILS = new Map([
  ["x25519mlkem768", "Hybrid ML-KEM-768 and X25519."],
  ["secp256r1mlkem768", "Hybrid ML-KEM-768 and P-256."],
  ["secp384r1mlkem1024", "Hybrid ML-KEM-1024 and P-384."],
  ["x25519kyber768draft00", "Obsolete Kyber-768 draft, hybrid with X25519."],
  ["p256kyber768draft00", "Obsolete Kyber-768 draft, hybrid with P-256."],
  ["x25519", "Classical elliptic curve."],
  ["x448", "Classical elliptic curve."],
  ["p-256", "Classical P-256."],
  ["secp256r1", "Classical P-256."],
  ["prime256v1", "Classical P-256."],
  ["p-384", "Classical P-384."],
  ["secp384r1", "Classical P-384."],
  ["p-521", "Classical P-521."],
  ["secp521r1", "Classical P-521."],
  ["ecdhe_rsa", "Classical ECDHE with an RSA certificate."],
  ["ecdhe_ecdsa", "Classical ECDHE with an ECDSA certificate."],
  ["rsa", "Classical RSA key transport."],
  ["dhe_rsa", "Classical finite-field Diffie-Hellman."],
]);

const CIPHERS = new Map([
  ["AES_128_GCM", "AES-128-GCM"],
  ["AES_256_GCM", "AES-256-GCM"],
  ["CHACHA20_POLY1305", "ChaCha20-Poly1305"],
]);

export const SCOPE_NOTE =
  "This is only the connection from this browser to the host in the address bar, usually the site or its CDN. It does not show a CDN-to-origin hop, SSH, or a private network.";

const CACHEABLE = new Set(["pq", "classical", "insecure"]);

export function tabStorageKey(tabId) {
  return `tab:${tabId}`;
}

export function originStorageKey(origin) {
  return `origin:${origin}`;
}

export function hostnameOf(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
}

export function originOf(url) {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
    return parsed.origin;
  } catch {
    return "";
  }
}

export function isCacheable(state) {
  return Boolean(state && CACHEABLE.has(state.status));
}

export function forUrl(state, url) {
  return {
    ...state,
    url,
    hostname: hostnameOf(url) || state.hostname,
  };
}

export function explainDebuggerError(message) {
  const text = plainDebuggerMessage(message);
  if (/another debugger is already attached/i.test(text)) {
    return "DevTools is open on this tab. Close it and check again, or read the key exchange group in the Security panel.";
  }
  if (/cannot attach to this target/i.test(text)) {
    return "Chrome won't allow this page to be inspected. Certificate error pages often work this way.";
  }
  if (/timed out/i.test(text)) {
    return "Chrome didn't report the handshake in time. Check again.";
  }
  if (/cannot access|must request permission|extensions gallery|chrome:\/\//i.test(text)) {
    return "Chrome doesn't allow this page to be inspected.";
  }
  if (/canceled/i.test(text)) return "The check was interrupted.";
  return "The connection details couldn't be read.";
}

function plainDebuggerMessage(message) {
  const text = String(message || "");
  try {
    const parsed = JSON.parse(text);
    if (typeof parsed?.message === "string") return parsed.message;
  } catch {
    // Chrome sometimes rejects with a plain sentence instead of a JSON error.
  }
  return text;
}

export function idleState(url = "") {
  return {
    ...blank(url),
    status: "idle",
    headline: "Not checked",
    summary: "Check this page to read the TLS key exchange.",
  };
}

export function checkingState(url = "") {
  return {
    ...blank(url),
    status: "checking",
    headline: "Checking",
    summary: "Reading the TLS handshake for this tab.",
  };
}

export function errorState(url, summary) {
  return {
    ...blank(url),
    status: "error",
    headline: "Couldn't check",
    summary: summary || "The connection details couldn't be read.",
    scopeNote: isWebsite(url) ? SCOPE_NOTE : "",
    checkedAt: Date.now(),
  };
}

export function classify(input = {}) {
  const url = typeof input.url === "string" ? input.url : "";
  const group = clean(input.keyExchangeGroup);
  const keyExchange = clean(input.keyExchange);
  const protocol = clean(input.protocol);
  const display = group || keyExchange;
  const now = Number.isFinite(input.now) ? input.now : Date.now();
  const validFrom = toMillis(input.validFrom);
  const validTo = toMillis(input.validTo);
  const signature = input.signature || null;

  if (!isWebsite(url)) {
    return {
      ...blank(url),
      status: "unavailable",
      headline: "Nothing to check",
      summary: "Browser pages don't have a website TLS connection to measure.",
      checkedAt: input.checkedAt || now,
    };
  }

  let status = "unknown";
  if (isPostQuantum(group, keyExchange)) status = "pq";
  else if (display) status = "classical";
  else if (/^http:/i.test(url)) status = "insecure";

  const warnings = [];
  const sawTls = Boolean(display || protocol);
  if (sawTls && validTo && validTo < now) warnings.push("The certificate expired.");
  else if (sawTls && (input.securityState === "insecure" || input.securityState === "insecure-broken")) {
    warnings.push("Chrome does not trust this certificate.");
  }
  if (input.certificateHasSha1Signature) warnings.push("A certificate in this chain is signed with SHA-1.");
  if ((input.certificateHasWeakSignature || signature?.weak) && !input.certificateHasSha1Signature) {
    warnings.push("The certificate uses a weak signature.");
  }
  if (input.obsoleteSslProtocol) warnings.push("The TLS protocol is obsolete.");

  return {
    ...blank(url),
    status,
    headline: headlineFor(status),
    summary: summaryFor({ status, display, url, protocol }),
    group: display,
    groupLabel: group ? "Key exchange group" : display ? "Key exchange" : "",
    groupDetail: status === "pq" || status === "classical" ? describeGroup(display) : "",
    protocol,
    cipher: prettyCipher(clean(input.cipher)),
    subject: clean(input.subjectName),
    issuer: clean(input.issuer),
    signatureName: signature?.name || "",
    validFrom,
    validTo,
    warnings,
    signatureNote: signatureNote(signature),
    scopeNote: SCOPE_NOTE,
    securityState: clean(input.securityState),
    checkedAt: input.checkedAt || now,
  };
}

function blank(url) {
  return {
    status: "idle",
    url,
    hostname: hostnameOf(url),
    headline: "",
    summary: "",
    group: "",
    groupLabel: "",
    groupDetail: "",
    protocol: "",
    cipher: "",
    subject: "",
    issuer: "",
    signatureName: "",
    validFrom: null,
    validTo: null,
    warnings: [],
    signatureNote: "",
    scopeNote: "",
    securityState: "",
    checkedAt: 0,
  };
}

function headlineFor(status) {
  switch (status) {
    case "pq":
      return "Post-quantum key exchange";
    case "classical":
      return "Not post-quantum";
    case "insecure":
      return "Not encrypted";
    case "unknown":
      return "Key exchange unknown";
    default:
      return "Nothing to check";
  }
}

function summaryFor({ status, display, url, protocol }) {
  if (status === "pq") {
    if (/kyber/i.test(display) && /draft/i.test(display)) {
      return "The key agreement includes a post-quantum algorithm, using the older Kyber draft rather than ML-KEM. A recording of this traffic stays protected against a later quantum break of the elliptic curve.";
    }
    if (isHybrid(display)) {
      return "Session keys were agreed with a post-quantum hybrid. A recording of this traffic stays confidential if the post-quantum half holds, even when a quantum computer can break the elliptic curve.";
    }
    return "Session keys were agreed with a post-quantum key exchange. A recording of this traffic is much harder to decrypt later with a quantum computer.";
  }
  if (status === "classical") {
    const named = display ? `${display} is a classical key agreement.` : "The key agreement is classical.";
    return `${named} Traffic recorded today could be decrypted later by a quantum computer that breaks it. The symmetric cipher is not the part at risk.`;
  }
  if (status === "insecure") {
    return "This page has no TLS. The connection is not encrypted, so it is not post-quantum.";
  }
  if (/^https:/i.test(url) && !protocol) {
    return "Chrome didn't report a TLS handshake for this page. It may have failed to load.";
  }
  return "Chrome didn't report a key-exchange group for this connection.";
}

function describeGroup(display) {
  if (!display) return "";
  const known = GROUP_DETAILS.get(display.toLowerCase());
  if (known) return known;
  if (isPostQuantum(display, "")) {
    return isHybrid(display) ? "Hybrid post-quantum key exchange." : "Post-quantum key exchange.";
  }
  return "Classical key exchange.";
}

function signatureNote(signature) {
  if (!signature?.name) return "";
  if (signature.pq === true) return "The certificate signature is post-quantum too, which is still uncommon.";
  if (signature.pq === false) {
    return "The certificate signature is not post-quantum. That is separate from the key exchange.";
  }
  return "";
}

function isPostQuantum(group, keyExchange) {
  return PQ_PATTERN.test(group) || PQ_PATTERN.test(keyExchange);
}

function isHybrid(display) {
  return PQ_PATTERN.test(display) && /x25519|x448|secp|p-?256|p-?384|p-?521|p256|p384|p521/i.test(display);
}

function isWebsite(url) {
  return /^https?:\/\//i.test(url);
}

function prettyCipher(cipher) {
  if (!cipher) return "";
  return CIPHERS.get(cipher) || cipher.replaceAll("_", "-");
}

function clean(value) {
  return typeof value === "string" ? value.trim() : "";
}

function toMillis(value) {
  if (value == null || value === "") return null;
  const number = Number(value);
  if (!Number.isFinite(number) || number <= 0) return null;
  return number > 1e12 ? number : Math.round(number * 1000);
}
