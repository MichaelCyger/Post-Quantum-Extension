import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { signatureFromCertificate, signatureFromScheme } from "../lib/cert.js";

test("reads Ed25519 from a synthetic certificate", () => {
  const certificate = sequence(
    concat(
      sequence(new Uint8Array([0x01, 0x01, 0xff])),
      sequence(oid(new Uint8Array([0x2b, 0x65, 0x70]))),
      tlv(0x03, new Uint8Array([0x00])),
    ),
  );
  const parsed = signatureFromCertificate(toBase64(certificate));
  assert.deepEqual(parsed, {
    oid: "1.3.101.112",
    name: "Ed25519",
    pq: false,
    weak: false,
  });
});

test("accepts PEM armor around the same certificate", () => {
  const certificate = sequence(
    concat(
      sequence(new Uint8Array([0x02, 0x01, 0x01])),
      sequence(oid(new Uint8Array([0x2b, 0x65, 0x70]))),
      tlv(0x03, new Uint8Array([0x00])),
    ),
  );
  const pem = `-----BEGIN CERTIFICATE-----\n${toBase64(certificate)}\n-----END CERTIFICATE-----\n`;
  assert.equal(signatureFromCertificate(pem).name, "Ed25519");
});

test("reads real leaf certificates captured from Chrome", () => {
  const cloudflare = signatureFromCertificate(fixture("cloudflare.b64"));
  const github = signatureFromCertificate(fixture("github.b64"));
  const badssl = signatureFromCertificate(fixture("badssl.b64"));
  assert.equal(cloudflare.name, "ECDSA with SHA-256");
  assert.equal(cloudflare.pq, false);
  assert.equal(github.name, "ECDSA with SHA-256");
  assert.equal(badssl.name, "RSA with SHA-256");
  assert.equal(badssl.oid, "1.2.840.113549.1.1.11");
});

test("maps the TLS signature scheme Chrome reports for ECDSA P-256", () => {
  assert.equal(signatureFromScheme(1027).name, "ECDSA with SHA-256");
  assert.equal(signatureFromScheme(1027).pq, false);
  assert.equal(signatureFromScheme(0), null);
  assert.equal(signatureFromScheme(9999).pq, null);
});

test("rejects garbage", () => {
  assert.equal(signatureFromCertificate(""), null);
  assert.equal(signatureFromCertificate("not a certificate"), null);
  assert.equal(signatureFromCertificate(null), null);
});

function fixture(name) {
  return readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8");
}

function sequence(content) {
  return tlv(0x30, content);
}

function oid(bytes) {
  return tlv(0x06, bytes);
}

function tlv(tag, content) {
  const body = content instanceof Uint8Array ? content : new Uint8Array(content);
  if (body.length < 128) return concat(new Uint8Array([tag, body.length]), body);
  if (body.length > 255) throw new Error("test helper only encodes one length byte");
  return concat(new Uint8Array([tag, 0x81, body.length]), body);
}

function concat(...parts) {
  const bytes = parts.map((part) => (part instanceof Uint8Array ? part : new Uint8Array(part)));
  const out = new Uint8Array(bytes.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of bytes) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function toBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}
