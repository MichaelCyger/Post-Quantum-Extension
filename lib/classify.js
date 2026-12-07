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
  "This measures the connection from this browser to the site in the address bar, often a CDN. A CDN-to-origin hop, SSH, and a private network are separate checks.";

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
    headline: "Not checked yet",
    summary: "Check this page to see if its session keys use PQC.",
  };
}

export function checkingState(url = "") {
  return {
    ...blank(url),
    status: "checking",
    headline: "Checking",
    summary: "Reading how this page agreed on its keys.",
  };
}

export function errorState(url, summary) {
  return {
    ...blank(url),
    status: "error",
    headline: "Couldn't check",
    summary: summary || "The connection details couldn't be read.",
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
      summary: "Browser pages have no website connection to measure.",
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
    summary: summaryFor({ status, url, protocol }),
    group: display,
    groupLabel: group ? "Key exchange group" : display ? "Key exchange" : "",
    groupDetail: status === "pq" || status === "classical" ? describeGroup(display) : "",
    cards: cardsFor({ status, display, signature, hostname: hostnameOf(url), cipher: prettyCipher(clean(input.cipher)) }),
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
    cards: [],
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
      return "Session keys are PQC";
    case "classical":
      return "Session keys are not PQC";
    case "insecure":
      return "Not encrypted";
    case "unknown":
      return "Couldn't tell";
    default:
      return "Nothing to check";
  }
}

function summaryFor({ status, url, protocol }) {
  if (status === "pq" || status === "classical" || status === "insecure") return "";
  if (/^https:/i.test(url) && !protocol) {
    return "Chrome didn't report a handshake for this page. It may have failed to load.";
  }
  return "Chrome didn't report how this connection agreed on its keys.";
}

function cardsFor({ status, display, signature, hostname, cipher }) {
  if (status !== "pq" && status !== "classical" && status !== "insecure") return [];
  return [sessionCard({ status, display, cipher }), certificateCard({ status, signature, hostname })];
}

function sessionCard({ status, display, cipher }) {
  if (status === "insecure") {
    return {
      label: "Session keys",
      verdict: "None",
      tone: "no",
      detail: "This page has no SSL, so the browser and the site never agreed on keys.",
    };
  }
  if (status === "pq" && /kyber/i.test(display) && /draft/i.test(display)) {
    return {
      label: "Session keys",
      verdict: "PQC",
      tone: "pq",
      detail: "Post-quantum cryptography, using the older Kyber draft beside a classical curve. A recording stays protected if that half holds.",
    };
  }
  if (status === "pq" && isHybrid(display)) {
    return {
      label: "Session keys",
      verdict: "PQC",
      tone: "pq",
      detail: "A classical curve and ML\u2011KEM agreed the keys together. A recording stays confidential if ML\u2011KEM holds.",
    };
  }
  if (status === "pq") {
    return {
      label: "Session keys",
      verdict: "PQC",
      tone: "pq",
      detail: "The keys were agreed with post-quantum cryptography. A recording is much harder to decrypt later.",
    };
  }
  const named = display ? `${display} is a classical agreement.` : "The agreement is classical.";
  const lock = cipher ? `${cipher} stays safe once a key exists.` : "The cipher stays safe once a key exists.";
  return {
    label: "Session keys",
    verdict: "Not PQC",
    tone: "no",
    detail: `${named} A recording made today could be read later. ${lock}`,
  };
}

function certificateCard({ status, signature, hostname }) {
  const who = hostname ? `It proves this is ${hostname}.` : "It proves the site's identity.";
  if (status === "insecure") {
    return {
      label: "SSL certificate",
      verdict: "None",
      tone: "no",
      detail: "There is no certificate on an unencrypted page.",
    };
  }
  if (signature?.pq === true) {
    const name = signature.name ? `${signature.name} is a post-quantum signature.` : "The certificate signature is post-quantum.";
    return {
      label: "SSL certificate",
      verdict: "PQC",
      tone: "pq",
      detail: `${name} ${who} That is still rare.`,
    };
  }
  if (signature?.name) {
    return {
      label: "SSL certificate",
      verdict: "Not PQC yet",
      tone: "wait",
      detail: `${signature.name} is a classical signature. ${who} Browsers still accept that, and it is separate from the session keys.`,
    };
  }
  return {
    label: "SSL certificate",
    verdict: "Not shown",
    tone: "wait",
    detail: `Chrome didn't report the signature. ${who} Public certificates are still classical almost everywhere.`,
  };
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
  if (signature.pq === true) return "The SSL certificate uses a post-quantum signature, which is still rare.";
  if (signature.pq === false) return "The SSL certificate is not PQC yet. That is separate from the session keys.";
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
