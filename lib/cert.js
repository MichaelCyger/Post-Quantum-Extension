const TLS_SIGNATURES = new Map([
  [0x0401, { name: "RSA with SHA-256", pq: false }],
  [0x0501, { name: "RSA with SHA-384", pq: false }],
  [0x0601, { name: "RSA with SHA-512", pq: false }],
  [0x0403, { name: "ECDSA with SHA-256", pq: false }],
  [0x0503, { name: "ECDSA with SHA-384", pq: false }],
  [0x0603, { name: "ECDSA with SHA-512", pq: false }],
  [0x0804, { name: "RSA-PSS with SHA-256", pq: false }],
  [0x0805, { name: "RSA-PSS with SHA-384", pq: false }],
  [0x0806, { name: "RSA-PSS with SHA-512", pq: false }],
  [0x0807, { name: "Ed25519", pq: false }],
  [0x0808, { name: "Ed448", pq: false }],
  [0x0809, { name: "RSA-PSS with SHA-256", pq: false }],
  [0x080a, { name: "RSA-PSS with SHA-384", pq: false }],
  [0x080b, { name: "RSA-PSS with SHA-512", pq: false }],
]);

// Chrome reports the TLS CertificateVerify scheme as an integer on Network.securityDetails.
export function signatureFromScheme(value) {
  const code = Number(value);
  if (!Number.isInteger(code) || code <= 0) return null;
  const known = TLS_SIGNATURES.get(code);
  const hex = `0x${code.toString(16).padStart(4, "0")}`;
  if (!known) return { oid: hex, name: `TLS signature ${hex}`, pq: null, weak: false };
  return { oid: hex, name: known.name, pq: known.pq, weak: false };
}

const SIGNATURES = new Map([
  ["1.2.840.10045.4.3.1", { name: "ECDSA with SHA-1", pq: false, weak: true }],
  ["1.2.840.10045.4.3.2", { name: "ECDSA with SHA-256", pq: false }],
  ["1.2.840.10045.4.3.3", { name: "ECDSA with SHA-384", pq: false }],
  ["1.2.840.10045.4.3.4", { name: "ECDSA with SHA-512", pq: false }],
  ["1.2.840.113549.1.1.4", { name: "RSA with MD5", pq: false, weak: true }],
  ["1.2.840.113549.1.1.5", { name: "RSA with SHA-1", pq: false, weak: true }],
  ["1.2.840.113549.1.1.11", { name: "RSA with SHA-256", pq: false }],
  ["1.2.840.113549.1.1.12", { name: "RSA with SHA-384", pq: false }],
  ["1.2.840.113549.1.1.13", { name: "RSA with SHA-512", pq: false }],
  ["1.2.840.113549.1.1.10", { name: "RSA-PSS", pq: false }],
  ["1.3.101.110", { name: "X25519", pq: false }],
  ["1.3.101.111", { name: "X448", pq: false }],
  ["1.3.101.112", { name: "Ed25519", pq: false }],
  ["1.3.101.113", { name: "Ed448", pq: false }],
  ["2.16.840.1.101.3.4.3.17", { name: "ML-DSA-44", pq: true }],
  ["2.16.840.1.101.3.4.3.18", { name: "ML-DSA-65", pq: true }],
  ["2.16.840.1.101.3.4.3.19", { name: "ML-DSA-87", pq: true }],
]);

// Reads the signature algorithm from a leaf certificate. Chrome's DevTools
// protocol returns the certificate as base64 DER, sometimes with PEM armor.
export function signatureFromCertificate(encoded) {
  if (typeof encoded !== "string" || encoded.trim() === "") return null;
  const der = decodeBase64(encoded);
  if (!der) return null;

  const certificate = readTlv(der, 0);
  if (!certificate || certificate.tag !== 0x30) return null;
  const tbs = readTlv(der, certificate.start);
  if (!tbs) return null;
  const signature = readTlv(der, tbs.end);
  if (!signature || signature.tag !== 0x30) return null;
  const oid = readTlv(der, signature.start);
  if (!oid || oid.tag !== 0x06) return null;

  const id = decodeOid(der.subarray(oid.start, oid.end));
  if (!id) return null;
  const known = SIGNATURES.get(id);
  return {
    oid: id,
    name: known?.name || id,
    pq: known ? known.pq : null,
    weak: Boolean(known?.weak),
  };
}

function decodeBase64(input) {
  const cleaned = input
    .replace(/-----[A-Z0-9 ]+-----/gi, "")
    .replace(/\s+/g, "")
    .replace(/-/g, "+")
    .replace(/_/g, "/");
  if (!cleaned) return null;
  const padded = cleaned + "=".repeat((4 - (cleaned.length % 4)) % 4);
  try {
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    return bytes;
  } catch {
    return null;
  }
}

function readTlv(bytes, offset) {
  if (offset < 0 || offset + 2 > bytes.length) return null;
  const tag = bytes[offset];
  let length = bytes[offset + 1];
  let header = 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 4 || offset + 2 + count > bytes.length) return null;
    length = 0;
    for (let i = 0; i < count; i += 1) length = length * 256 + bytes[offset + 2 + i];
    header = 2 + count;
  }
  const start = offset + header;
  const end = start + length;
  if (end > bytes.length) return null;
  return { tag, start, end };
}

function decodeOid(bytes) {
  if (!bytes.length) return "";
  const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40];
  let value = 0;
  let pending = false;
  for (let i = 1; i < bytes.length; i += 1) {
    pending = true;
    value = value * 128 + (bytes[i] & 0x7f);
    if ((bytes[i] & 0x80) === 0) {
      parts.push(value);
      value = 0;
      pending = false;
    }
  }
  if (pending) return "";
  return parts.join(".");
}
