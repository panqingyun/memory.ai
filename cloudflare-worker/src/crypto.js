/**
 * Cryptographic & validation utilities for Cloudflare Workers (WebCrypto native).
 * Zero third-party dependencies.
 */

const TE = new TextEncoder();

export const USERNAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$/;
export const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
export const ENC_ALG = "AES-256-GCM";
export const MAX_CT_BYTES = 512 * 1024;
const PBKDF2_ITERS = 100000;

export class ApiError extends Error {
  constructor(status, message, extra = null) {
    super(message);
    this.status = status;
    this.message = message;
    this.extra = extra;
  }
}

export function isoNow(offsetDays = 0) {
  const ms = Date.now() + offsetDays * 86400 * 1000;
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/, "+00:00");
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function bytesToBase64(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function strictBase64Decode(str, fieldName = "base64") {
  if (typeof str !== "string" || !str.trim()) {
    throw new ApiError(400, `${fieldName} 必须是非空 base64 字符串`);
  }
  const s = str.trim();
  if (s.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) {
    throw new ApiError(400, `${fieldName} 不是合法 base64`);
  }
  try {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    throw new ApiError(400, `${fieldName} 不是合法 base64`);
  }
}

export function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) {
    return false;
  }
  if (typeof crypto.subtle?.timingSafeEqual === "function") {
    return crypto.subtle.timingSafeEqual(a, b);
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export async function sha256Bytes(data) {
  const input = typeof data === "string" ? TE.encode(data) : data;
  const buf = await crypto.subtle.digest("SHA-256", input);
  return new Uint8Array(buf);
}

export async function sha256Hex(data) {
  return bytesToHex(await sha256Bytes(data));
}

export async function tokenHash(token) {
  return sha256Hex(token);
}

export function randomToken(numBytes = 32) {
  const buf = new Uint8Array(numBytes);
  crypto.getRandomValues(buf);
  return bytesToBase64Url(buf);
}

export async function hashPassword(password) {
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const key = await crypto.subtle.importKey("raw", TE.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: PBKDF2_ITERS, hash: "SHA-256" },
    key,
    256
  );
  return `pbkdf2_sha256$${PBKDF2_ITERS}$${bytesToBase64(salt)}$${bytesToBase64(new Uint8Array(bits))}`;
}

export async function verifyPassword(password, stored) {
  if (typeof password !== "string" || typeof stored !== "string") return false;
  const parts = stored.split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2_sha256") return false;
  const iters = Number(parts[1]);
  if (!Number.isInteger(iters) || iters < 10000 || iters > 100000) return false;
  try {
    const salt = strictBase64Decode(parts[2], "salt");
    const expected = strictBase64Decode(parts[3], "hash");
    const key = await crypto.subtle.importKey("raw", TE.encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt, iterations: iters, hash: "SHA-256" },
      key,
      expected.length * 8
    );
    return constantTimeEqual(new Uint8Array(bits), expected);
  } catch {
    return false;
  }
}

export function isZk1Secret(value) {
  if (typeof value !== "string" || !value.startsWith("zk1$") || value.length !== 48) return false;
  try {
    return strictBase64Decode(value.slice(4), "zk1").length === 32;
  } catch {
    return false;
  }
}

export function validateCredentials(username, password) {
  if (!USERNAME_RE.test(username || "")) {
    throw new ApiError(400, "用户名需为 3-32 位字母、数字、点、下划线或短横线，且以字母或数字开头");
  }
  if (typeof password !== "string" || password.length < 8 || password.length > 200) {
    throw new ApiError(400, "密码长度需为 8-200 个字符");
  }
}

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalJson).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

export async function chainDigest(prevHash, payload) {
  return sha256Hex(canonicalJson({ prev_hash: prevHash, payload }));
}

export function validateEntryEnvelope(envelope) {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    throw new ApiError(400, "enc 必须是对象");
  }
  const allowed = new Set(["v", "alg", "nonce", "ct"]);
  const extra = Object.keys(envelope).filter((k) => !allowed.has(k));
  if (extra.length) {
    throw new ApiError(400, "enc 含未知字段：" + extra.sort().join(", "));
  }
  if (envelope.v !== 1) throw new ApiError(400, "enc.v 必须为 1");
  if (envelope.alg !== ENC_ALG) throw new ApiError(400, "enc.alg 必须为 " + ENC_ALG);
  const nonce = strictBase64Decode(envelope.nonce, "enc.nonce");
  if (nonce.length !== 12) throw new ApiError(400, "enc.nonce 必须是 12 字节");
  const ct = strictBase64Decode(envelope.ct, "enc.ct");
  if (ct.length < 16) throw new ApiError(400, "enc.ct 太短");
  if (ct.length > MAX_CT_BYTES) throw new ApiError(400, "enc.ct 过大");
  return { v: 1, alg: ENC_ALG, nonce: envelope.nonce.trim(), ct: envelope.ct.trim() };
}

export function validateRecoveryBlob(blob) {
  if (!blob || typeof blob !== "object" || Array.isArray(blob)) {
    throw new ApiError(400, "blob 必须是对象");
  }
  const allowed = new Set(["v", "alg", "nonce", "ct"]);
  if (Object.keys(blob).some((k) => !allowed.has(k))) {
    throw new ApiError(400, "blob 含未知字段");
  }
  if (blob.v !== 1 || blob.alg !== ENC_ALG) {
    throw new ApiError(400, "blob.v 必须为 1 且 alg=AES-256-GCM");
  }
  const nonce = strictBase64Decode(blob.nonce, "blob.nonce");
  const ct = strictBase64Decode(blob.ct, "blob.ct");
  if (nonce.length !== 12 || ct.length < 16 || ct.length > 4096) {
    throw new ApiError(400, "blob 长度不合法");
  }
  return { v: 1, alg: ENC_ALG, nonce: blob.nonce.trim(), ct: blob.ct.trim() };
}

export function validateVaultEnvelope(envelope) {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    throw new ApiError(400, "vault envelope 必须是 JSON 对象");
  }
  const allowedTop = new Set(["format", "kdf", "enc", "updated_at"]);
  if (Object.keys(envelope).some((k) => !allowedTop.has(k))) {
    throw new ApiError(400, "vault envelope 包含未知或明文字段");
  }
  if (envelope.format !== "ai-vault-v1") {
    throw new ApiError(400, "vault format 必须为 ai-vault-v1");
  }
  const kdf = envelope.kdf;
  if (!kdf || typeof kdf !== "object" || Array.isArray(kdf)) {
    throw new ApiError(400, "vault.kdf 必须是对象");
  }
  const salt = strictBase64Decode(String(kdf.salt || ""), "vault.kdf.salt");
  if (salt.length < 16 || salt.length > 64) {
    throw new ApiError(400, "vault.kdf.salt 长度不合法");
  }
  let cleanKdf;
  if (kdf.alg === "pbkdf2-sha256") {
    const ok = new Set(["alg", "iterations", "salt"]);
    if (Object.keys(kdf).some((k) => !ok.has(k))) throw new ApiError(400, "vault.kdf 含未知字段");
    const iters = Number(kdf.iterations);
    if (!Number.isInteger(iters) || iters < 100000 || iters > 2000000) {
      throw new ApiError(400, "vault.kdf.iterations 需在 100000-2000000 之间");
    }
    cleanKdf = { alg: "pbkdf2-sha256", iterations: iters, salt: String(kdf.salt).trim() };
  } else if (kdf.alg === "scrypt") {
    const ok = new Set(["alg", "n", "r", "p", "salt"]);
    if (Object.keys(kdf).some((k) => !ok.has(k))) throw new ApiError(400, "vault.kdf 含未知字段");
    const n = Number(kdf.n), r = Number(kdf.r), p = Number(kdf.p);
    if (!Number.isInteger(n) || !Number.isInteger(r) || !Number.isInteger(p)) {
      throw new ApiError(400, "vault.kdf scrypt 参数必须是整数");
    }
    if (n < 16384 || n > 262144 || (n & (n - 1)) !== 0 || r < 1 || r > 32 || p < 1 || p > 16) {
      throw new ApiError(400, "vault.kdf scrypt 参数超出允许范围");
    }
    cleanKdf = { alg: "scrypt", n, r, p, salt: String(kdf.salt).trim() };
  } else {
    throw new ApiError(400, "vault.kdf.alg 必须为 pbkdf2-sha256 或 scrypt");
  }

  const enc = envelope.enc;
  if (!enc || typeof enc !== "object" || Array.isArray(enc)) {
    throw new ApiError(400, "vault.enc 必须是对象");
  }
  const okEnc = new Set(["v", "alg", "nonce", "ct"]);
  if (Object.keys(enc).some((k) => !okEnc.has(k))) throw new ApiError(400, "vault.enc 含未知字段");
  if (enc.v !== 1 || enc.alg !== ENC_ALG) {
    throw new ApiError(400, "vault.enc.v 必须为 1 且 alg=AES-256-GCM");
  }
  const nonce = strictBase64Decode(String(enc.nonce || ""), "vault.enc.nonce");
  const ct = strictBase64Decode(String(enc.ct || ""), "vault.enc.ct");
  if (nonce.length !== 12 || ct.length < 16 || ct.length > 500000) {
    throw new ApiError(400, "vault.enc 长度不合法");
  }
  return {
    format: "ai-vault-v1",
    kdf: cleanKdf,
    enc: { v: 1, alg: ENC_ALG, nonce: String(enc.nonce).trim(), ct: String(enc.ct).trim() },
    updated_at: String(envelope.updated_at || isoNow()),
  };
}
