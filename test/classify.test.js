import assert from "node:assert/strict";
import test from "node:test";
import { classify, explainDebuggerError, originOf } from "../lib/classify.js";

const NOW = Date.UTC(2026, 11, 3, 12, 0, 0);

test("hybrid ML-KEM group is post-quantum", () => {
  const state = classify({
    url: "https://www.cloudflare.com/",
    securityState: "secure",
    protocol: "QUIC",
    keyExchange: "",
    keyExchangeGroup: "X25519MLKEM768",
    cipher: "AES_128_GCM",
    subjectName: "www.cloudflare.com",
    issuer: "WE1",
    validFrom: 1794848767,
    validTo: 1802628364,
    signature: { name: "ECDSA with SHA-256", pq: false, oid: "1.2.840.10045.4.3.2" },
    checkedAt: 1,
    now: NOW,
  });

  assert.equal(state.status, "pq");
  assert.equal(state.headline, "Session keys are PQC");
  assert.equal(state.group, "X25519MLKEM768");
  assert.equal(state.groupLabel, "Key exchange group");
  assert.equal(state.groupDetail, "Hybrid ML-KEM-768 and X25519.");
  assert.equal(state.protocol, "QUIC");
  assert.equal(state.cipher, "AES-128-GCM");
  assert.equal(state.hostname, "www.cloudflare.com");
  assert.equal(state.validFrom, 1794848767000);
  assert.equal(state.summary, "");
  assert.equal(state.cards[0].verdict, "PQC");
  assert.match(state.cards[0].detail, /ML.KEM/);
  assert.equal(state.cards[1].label, "SSL certificate");
  assert.equal(state.cards[1].verdict, "Not PQC yet");
  assert.equal(state.cards[1].tone, "wait");
  assert.match(state.cards[1].detail, /ECDSA with SHA-256/);
  assert.match(state.cards[1].detail, /www\.cloudflare\.com/);
  assert.match(state.signatureNote, /not PQC yet/);
  assert.equal(state.warnings.length, 0);
  assert.ok(state.scopeNote);
});

test("plain X25519 is classical", () => {
  const state = classify({
    url: "https://github.com/",
    securityState: "secure",
    protocol: "TLS 1.3",
    keyExchangeGroup: "X25519",
    cipher: "AES_128_GCM",
    checkedAt: 1,
    now: NOW,
  });
  assert.equal(state.status, "classical");
  assert.equal(state.headline, "Session keys are not PQC");
  assert.equal(state.groupDetail, "Classical elliptic curve.");
  assert.equal(state.cards[0].verdict, "Not PQC");
  assert.match(state.cards[0].detail, /X25519 is a classical agreement/);
  assert.match(state.cards[0].detail, /AES-128-GCM stays safe/);
  assert.equal(state.cards[1].verdict, "Not shown");
});

test("recognizes the other standard hybrid groups and the Kyber draft", () => {
  assert.equal(classify({ url: "https://a.example/", keyExchangeGroup: "SecP256r1MLKEM768" }).status, "pq");
  assert.equal(classify({ url: "https://a.example/", keyExchangeGroup: "SecP384r1MLKEM1024" }).status, "pq");
  const draft = classify({ url: "https://a.example/", keyExchangeGroup: "X25519Kyber768Draft00" });
  assert.equal(draft.status, "pq");
  assert.match(draft.cards[0].detail, /older Kyber draft/);
  assert.equal(
    classify({ url: "https://a.example/", keyExchangeGroup: "x25519mlkem768" }).status,
    "pq",
  );
});

test("TLS 1.2 ECDHE without a group is classical and can be untrusted", () => {
  const state = classify({
    url: "https://expired.badssl.com/",
    securityState: "insecure-broken",
    protocol: "TLS 1.2",
    keyExchange: "ECDHE_RSA",
    keyExchangeGroup: null,
    cipher: "AES_128_GCM",
    validTo: 1_000,
    now: NOW,
    checkedAt: 1,
  });
  assert.equal(state.status, "classical");
  assert.equal(state.group, "ECDHE_RSA");
  assert.equal(state.groupLabel, "Key exchange");
  assert.ok(state.warnings.includes("The certificate expired."));
});

test("an untrusted certificate that is not expired gets a trust warning", () => {
  const state = classify({
    url: "https://untrusted.example/",
    securityState: "insecure",
    protocol: "TLS 1.3",
    keyExchangeGroup: "X25519",
    validTo: NOW + 86_400_000,
    now: NOW,
  });
  assert.deepEqual(state.warnings, ["Chrome does not trust this certificate."]);
});

test("plain HTTP is not encrypted", () => {
  const state = classify({ url: "http://neverssl.com/", securityState: "insecure", now: NOW });
  assert.equal(state.status, "insecure");
  assert.equal(state.headline, "Not encrypted");
  assert.equal(state.group, "");
});

test("browser pages are not checked", () => {
  const state = classify({ url: "chrome://settings/", now: NOW });
  assert.equal(state.status, "unavailable");
  assert.equal(state.scopeNote, "");
  assert.equal(originOf("chrome://newtab/"), "");
  assert.equal(originOf("https://github.com/features"), "https://github.com");
});

test("https without a handshake stays unknown", () => {
  const state = classify({ url: "https://down.example/", securityState: "insecure", now: NOW });
  assert.equal(state.status, "unknown");
  assert.match(state.summary, /failed to load/);
});

test("ML-DSA certificate signatures are called out as post-quantum", () => {
  const state = classify({
    url: "https://pq.example/",
    keyExchangeGroup: "X25519MLKEM768",
    protocol: "TLS 1.3",
    signature: { name: "ML-DSA-65", pq: true, oid: "2.16.840.1.101.3.4.3.18" },
    now: NOW,
  });
  assert.equal(state.signatureName, "ML-DSA-65");
  assert.equal(state.cards[1].verdict, "PQC");
  assert.match(state.cards[1].detail, /ML-DSA-65/);
  assert.match(state.signatureNote, /post-quantum signature/);
});

test("debugger errors become specific next steps", () => {
  assert.match(explainDebuggerError("Another debugger is already attached to the tab"), /DevTools/);
  assert.match(explainDebuggerError("Cannot access a chrome:// URL"), /doesn't allow/);
  assert.match(explainDebuggerError("Timed out waiting for security details"), /in time/);
  assert.match(explainDebuggerError("something else"), /couldn't be read/i);
});
