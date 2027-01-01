/**
 * memory-hub v2.7.0 API implementation for Cloudflare Workers + D1.
 * Full protocol parity with memory-hub/server.py + encstore.py.
 */

import {
  ApiError,
  UUID_RE,
  canonicalJson,
  chainDigest,
  hashPassword,
  isZk1Secret,
  isoNow,
  randomToken,
  tokenHash,
  validateCredentials,
  validateEntryEnvelope,
  validateRecoveryBlob,
  validateVaultEnvelope,
  verifyPassword,
} from "./crypto.js";
import {
  consumeBackupCode,
  generateBackupCodes,
  generateTotpSecret,
  makeOtpauthUri,
  qrSvg,
  verifyTotpCode,
} from "./totp.js";

const VERSION = "2.7.0";
const SESSION_DAYS = 30;
const API_TOKEN_DAYS = 180;
const MAX_API_TOKENS = 20;
const TRUSTED_DEVICE_DAYS = 30;
const MAX_TRUSTED_DEVICES = 10;
const MAX_BODY = 1_000_000;
const FAIL_WINDOW_SEC = 600;
const FAIL_MAX = 10;

function jsonResponse(status, payload) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    },
  });
}

function allowRegisterEnv(env) {
  const v = String(env.ALLOW_REGISTER ?? "1").trim().toLowerCase();
  return !["0", "false", "no", "off"].includes(v);
}

async function isRegisterAllowed(db, env) {
  try {
    const row = await db.prepare("SELECT value FROM settings WHERE key = 'allow_register'").first();
    if (row && row.value !== undefined && row.value !== null) {
      const v = String(row.value).trim().toLowerCase();
      return !["0", "false", "no", "off"].includes(v);
    }
  } catch {
    // Graceful fallback if settings table has not been migrated yet
  }
  return allowRegisterEnv(env);
}

async function setRegisterAllowed(db, allowed) {
  const val = allowed ? "1" : "0";
  const now = isoNow();
  await db
    .prepare(
      "INSERT INTO settings(key, value, updated_at) VALUES('allow_register', ?, ?) " +
      "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at"
    )
    .bind(val, now)
    .run();
  return Boolean(allowed);
}

function userPublic(row) {
  return {
    id: row.id,
    username: row.username,
    isAdmin: Boolean(row.is_admin),
    createdAt: row.created_at,
    lastLoginAt: row.last_login_at,
  };
}

function getBearer(request) {
  const h = request.headers.get("Authorization") || "";
  return h.slice(0, 7).toLowerCase() === "bearer " ? h.slice(7).trim() : "";
}

function clientIp(request) {
  return (
    request.headers.get("CF-Connecting-IP") ||
    request.headers.get("X-Real-IP") ||
    "unknown"
  ).trim();
}

async function readJson(request) {
  const cl = request.headers.get("Content-Length");
  if (cl !== null && Number(cl) > MAX_BODY) {
    throw new ApiError(413, "请求体过大");
  }
  const text = await request.text();
  if (text.length > MAX_BODY) {
    throw new ApiError(413, "请求体过大");
  }
  const clean = text.replace(/^\uFEFF/, "").trim();
  if (!clean) return {};
  let data;
  try {
    data = JSON.parse(clean);
  } catch {
    throw new ApiError(400, "请求体不是合法 JSON");
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw new ApiError(400, "请求体必须是 JSON 对象");
  }
  return data;
}

// --------------------------------------------------------------------------- rate limit (D1)
async function checkRateLimit(db, ip) {
  const nowSec = Math.floor(Date.now() / 1000);
  const row = await db.prepare("SELECT failures FROM rate_limits WHERE ip = ?").bind(ip).first();
  if (!row) return false;
  let arr = [];
  try { arr = JSON.parse(row.failures || "[]"); } catch { arr = []; }
  const recent = arr.filter((t) => nowSec - Number(t) < FAIL_WINDOW_SEC);
  if (recent.length !== arr.length) {
    await db.prepare("UPDATE rate_limits SET failures = ? WHERE ip = ?").bind(JSON.stringify(recent), ip).run();
  }
  return recent.length >= FAIL_MAX;
}

async function recordFailure(db, ip) {
  const nowSec = Math.floor(Date.now() / 1000);
  const row = await db.prepare("SELECT failures FROM rate_limits WHERE ip = ?").bind(ip).first();
  let arr = [];
  if (row) {
    try { arr = JSON.parse(row.failures || "[]"); } catch { arr = []; }
  }
  const recent = arr.filter((t) => nowSec - Number(t) < FAIL_WINDOW_SEC);
  recent.push(nowSec);
  await db
    .prepare("INSERT INTO rate_limits(ip, failures) VALUES(?, ?) ON CONFLICT(ip) DO UPDATE SET failures = excluded.failures")
    .bind(ip, JSON.stringify(recent))
    .run();
}

async function clearFailures(db, ip) {
  await db.prepare("DELETE FROM rate_limits WHERE ip = ?").bind(ip).run();
}

// --------------------------------------------------------------------------- sessions & devices
async function createSession(db, userId, days = SESSION_DAYS, label = null) {
  const token = randomToken(32);
  const now = isoNow();
  const expires = isoNow(days);
  const th = await tokenHash(token);
  await db.batch([
    db.prepare("INSERT INTO sessions(token_hash, user_id, created_at, expires_at, label) VALUES(?,?,?,?,?)")
      .bind(th, userId, now, expires, label),
    db.prepare("DELETE FROM sessions WHERE expires_at <= ?").bind(now),
  ]);
  return { token, expires, tokenHash: th };
}

async function requireUser(db, request) {
  const token = getBearer(request);
  if (!token) throw new ApiError(401, "未登录或登录已过期，请重新登录");
  const th = await tokenHash(token);
  const row = await db
    .prepare("SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?")
    .bind(th, isoNow())
    .first();
  if (!row) throw new ApiError(401, "未登录或登录已过期，请重新登录");
  if (row.disabled) throw new ApiError(403, "账号已停用");
  return { user: row, tokenHash: th };
}

async function requireAdmin(db, request) {
  const ctx = await requireUser(db, request);
  if (!ctx.user.is_admin) throw new ApiError(403, "需要管理员权限");
  return ctx;
}

async function createTrustedDevice(db, userId, label = "Desktop") {
  const tok = randomToken(32);
  const th = await tokenHash(tok);
  const now = isoNow();
  const expires = isoNow(TRUSTED_DEVICE_DAYS);
  const cleanLabel = String(label || "Desktop").trim().slice(0, 80) || "Desktop";
  await db.prepare("DELETE FROM trusted_devices WHERE expires_at <= ?").bind(now).run();
  await db
    .prepare("INSERT INTO trusted_devices(token_hash, user_id, label, created_at, last_used_at, expires_at) VALUES(?,?,?,?,?,?)")
    .bind(th, userId, cleanLabel, now, now, expires)
    .run();
  const { results } = await db
    .prepare("SELECT token_hash FROM trusted_devices WHERE user_id = ? ORDER BY last_used_at DESC")
    .bind(userId)
    .all();
  if (results.length > MAX_TRUSTED_DEVICES) {
    const deletes = results
      .slice(MAX_TRUSTED_DEVICES)
      .map((old) => db.prepare("DELETE FROM trusted_devices WHERE token_hash = ?").bind(old.token_hash));
    await db.batch(deletes);
  }
  return { token: tok, expires };
}

async function verifyTrustedDevice(db, userId, deviceToken) {
  if (!deviceToken) return false;
  const now = isoNow();
  const th = await tokenHash(deviceToken);
  const row = await db
    .prepare("SELECT token_hash FROM trusted_devices WHERE token_hash = ? AND user_id = ? AND expires_at > ?")
    .bind(th, userId, now)
    .first();
  if (!row) return false;
  await db.prepare("UPDATE trusted_devices SET last_used_at = ? WHERE token_hash = ?").bind(now, th).run();
  return true;
}

async function verifyUserTotpOrBackup(db, userId, totpRow, code) {
  const step = await verifyTotpCode(totpRow.secret, code, { window: 1 });
  if (step !== null) {
    const nowSec = Math.floor(Date.now() / 1000);
    await db.prepare("DELETE FROM used_totp WHERE used_at < ?").bind(nowSec - 120).run();
    const used = await db
      .prepare("SELECT 1 FROM used_totp WHERE user_id = ? AND step = ?")
      .bind(userId, step)
      .first();
    if (used) return false;
    await db
      .prepare("INSERT OR IGNORE INTO used_totp(user_id, step, used_at) VALUES(?,?,?)")
      .bind(userId, step, nowSec)
      .run();
    return true;
  }
  let hashes = [];
  try { hashes = JSON.parse(totpRow.recovery_hashes || "[]"); } catch { hashes = []; }
  const { ok, remaining } = await consumeBackupCode(code, hashes);
  if (ok) {
    await db
      .prepare("UPDATE totp SET recovery_hashes = ?, updated_at = ? WHERE user_id = ?")
      .bind(JSON.stringify(remaining), isoNow(), userId)
      .run();
    return true;
  }
  return false;
}

// --------------------------------------------------------------------------- entries (D1)
function rowToItem(row, successors) {
  let payload = {};
  try { payload = JSON.parse(row.payload); } catch { payload = {}; }
  const item = {
    seq: row.seq,
    id: row.id,
    hash: row.hash,
    created_at: payload.created_at ?? null,
    supersedes: row.supersedes ?? null,
    superseded_by: successors.get(row.id) ?? null,
  };
  if (payload.enc && typeof payload.enc === "object") {
    item.enc = payload.enc;
    item.encrypted = true;
  } else {
    for (const f of ["topic", "body", "kind", "tags", "projects", "sources", "assets"]) {
      if (f in payload) item[f] = payload[f];
    }
    item.encrypted = false;
  }
  return item;
}

async function listEntries(db, userId, { history = false } = {}) {
  const { results } = await db
    .prepare("SELECT seq, id, payload, supersedes, hash FROM entries WHERE user_id = ? ORDER BY seq ASC")
    .bind(userId)
    .all();
  const successors = new Map();
  let latestSeq = 0;
  for (const r of results) {
    if (Number(r.seq) > latestSeq) latestSeq = Number(r.seq);
    if (r.supersedes) successors.set(r.supersedes, r.id);
  }
  const items = [];
  for (const r of results) {
    if (!history && successors.has(r.id)) continue;
    items.push(rowToItem(r, successors));
  }
  return { items, latestSeq };
}

async function listEntriesAfterSeq(db, userId, afterSeq, { limit = 500, history = true } = {}) {
  const maxRow = await db
    .prepare("SELECT COALESCE(MAX(seq), 0) AS max_seq FROM entries WHERE user_id = ?")
    .bind(userId)
    .first();
  const latestSeq = Number(maxRow?.max_seq || 0);
  if (afterSeq >= latestSeq) {
    return { items: [], afterSeq, nextSeq: afterSeq, latestSeq, hasMore: false, limit };
  }

  const { results } = await db
    .prepare(
      "SELECT seq, id, payload, supersedes, hash FROM entries WHERE user_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?"
    )
    .bind(userId, afterSeq, limit + 1)
    .all();

  const hasMore = results.length > limit;
  const pageRows = hasMore ? results.slice(0, limit) : results;
  const successors = new Map();
  if (pageRows.length > 0) {
    const placeholders = pageRows.map(() => "?").join(",");
    const ids = pageRows.map((r) => r.id);
    const succRes = await db
      .prepare(`SELECT supersedes, id FROM entries WHERE user_id = ? AND supersedes IN (${placeholders})`)
      .bind(userId, ...ids)
      .all();
    for (const s of succRes.results || []) {
      if (s.supersedes) successors.set(s.supersedes, s.id);
    }
  }

  const items = [];
  for (const r of pageRows) {
    if (!history && successors.has(r.id)) continue;
    items.push(rowToItem(r, successors));
  }
  const nextSeq = pageRows.length > 0 ? Number(pageRows[pageRows.length - 1].seq) : afterSeq;
  return { items, afterSeq, nextSeq, latestSeq, hasMore, limit };
}

// --------------------------------------------------------------------------- router
export async function handleApi(request, env, route) {
  const db = env.DB;
  if (!db) return jsonResponse(500, { error: "D1 数据库未绑定" });

  const method = request.method.toUpperCase();
  const url = new URL(request.url);

  try {
    if (route === "health" && method === "GET") {
      return jsonResponse(200, {
        ok: true,
        service: "memory-hub",
        version: VERSION,
        backend: "cloudflare-workers-d1",
      });
    }

    if (route === "register") {
      if (method !== "POST") throw new ApiError(405, "method not allowed");
      if (!(await isRegisterAllowed(db, env))) throw new ApiError(403, "注册已关闭，请联系管理员");
      const data = await readJson(request);
      const username = String(data.username || "").trim();
      const password = data.password ?? "";
      validateCredentials(username, password);
      const vaultEnvelope = data.vault != null ? validateVaultEnvelope(data.vault) : null;
      const createAccess = Boolean(data.createAccessToken);

      const exists = await db.prepare("SELECT 1 FROM users WHERE username = ?").bind(username).first();
      if (exists) throw new ApiError(409, "用户名已存在");

      const countRow = await db.prepare("SELECT COUNT(*) AS cnt FROM users").first();
      const isFirst = Number(countRow?.cnt || 0) === 0;
      const reqScheme = data.authScheme === "zk1" && isZk1Secret(password) ? "zk1" : "legacy";
      const now = isoNow();
      const pwHash = await hashPassword(password);

      const ins = await db
        .prepare("INSERT INTO users(username, password_hash, created_at, is_admin, auth_scheme) VALUES(?,?,?,?,?)")
        .bind(username, pwHash, now, isFirst ? 1 : 0, reqScheme)
        .run();
      const userId = ins.meta.last_row_id;

      if (vaultEnvelope) {
        vaultEnvelope.updated_at = now;
        await db
          .prepare("INSERT INTO vaults(user_id, envelope, version, updated_at) VALUES(?,?,1,?)")
          .bind(userId, JSON.stringify(vaultEnvelope), now)
          .run();
      }
      const sess = await createSession(db, userId, SESSION_DAYS, null);
      let accessToken = null;
      if (createAccess) {
        const acc = await createSession(db, userId, API_TOKEN_DAYS, "Vault 默认接入令牌");
        accessToken = acc.token;
      }
      const user = await db.prepare("SELECT * FROM users WHERE id = ?").bind(userId).first();
      const resp = {
        token: sess.token,
        expiresAt: sess.expires,
        user: userPublic(user),
        vaultVersion: vaultEnvelope ? 1 : 0,
      };
      if (accessToken !== null) resp.accessToken = accessToken;
      return jsonResponse(201, resp);
    }

    if (route === "login") {
      if (method !== "POST") throw new ApiError(405, "method not allowed");
      const ip = clientIp(request);
      if (await checkRateLimit(db, ip)) {
        throw new ApiError(429, "尝试次数过多，请 10 分钟后再试");
      }
      const data = await readJson(request);
      const username = String(data.username || "").trim();
      const password = data.password;
      const row = await db.prepare("SELECT * FROM users WHERE username = ?").bind(username).first();
      if (!row || typeof password !== "string") {
        await recordFailure(db, ip);
        throw new ApiError(401, "用户名或密码错误");
      }

      const storedScheme = row.auth_scheme || "legacy";
      let upgradeToZk1Secret = null;
      if (storedScheme === "zk1") {
        if (!isZk1Secret(password)) {
          return jsonResponse(401, {
            error: "该账号已启用零知识认证（v2.6.0），请刷新网页或更新本地工具",
            code: "zk1_required",
          });
        }
        if (!(await verifyPassword(password, row.password_hash))) {
          await recordFailure(db, ip);
          throw new ApiError(401, "用户名或密码错误");
        }
      } else {
        if (data.authScheme === "zk1" && isZk1Secret(password)) {
          const legacyPw = data.legacyPassword;
          if (typeof legacyPw !== "string" || !legacyPw) {
            return jsonResponse(401, {
              error: "账号需完成一次性零知识认证升级",
              code: "legacy_upgrade_required",
            });
          }
          if (!(await verifyPassword(legacyPw, row.password_hash))) {
            await recordFailure(db, ip);
            throw new ApiError(401, "用户名或密码错误");
          }
          upgradeToZk1Secret = password;
        } else if (!(await verifyPassword(password, row.password_hash))) {
          await recordFailure(db, ip);
          throw new ApiError(401, "用户名或密码错误");
        }
      }

      if (row.disabled) throw new ApiError(403, "账号已停用");

      const totpRow = await db.prepare("SELECT * FROM totp WHERE user_id = ? AND enabled = 1").bind(row.id).first();
      let newDeviceToken = null;
      let newDeviceExpires = null;
      if (totpRow) {
        const devTok = String(data.deviceToken || "").trim();
        const trustedOk = Boolean(devTok) && (await verifyTrustedDevice(db, row.id, devTok));
        if (!trustedOk) {
          const totpCode = String(data.totpCode || "").trim();
          if (!totpCode) {
            return jsonResponse(401, {
              error: "请输入 6 位两步验证码（或备用恢复码）",
              code: "totp_required",
              deviceTokenInvalid: Boolean(devTok),
            });
          }
          if (!(await verifyUserTotpOrBackup(db, row.id, totpRow, totpCode))) {
            await recordFailure(db, ip);
            return jsonResponse(401, { error: "两步验证码错误或已使用", code: "totp_invalid" });
          }
          if (Boolean(data.rememberDevice)) {
            const dev = await createTrustedDevice(db, row.id, String(data.deviceLabel || "Desktop / Web"));
            newDeviceToken = dev.token;
            newDeviceExpires = dev.expires;
          }
        }
      }

      await clearFailures(db, ip);
      const sess = await createSession(db, row.id, SESSION_DAYS, null);
      const now = isoNow();
      const finalScheme = storedScheme === "zk1" || upgradeToZk1Secret ? "zk1" : "legacy";
      if (upgradeToZk1Secret) {
        const newHash = await hashPassword(upgradeToZk1Secret);
        await db
          .prepare("UPDATE users SET password_hash = ?, auth_scheme = 'zk1', last_login_at = ? WHERE id = ?")
          .bind(newHash, now, row.id)
          .run();
      } else {
        await db.prepare("UPDATE users SET last_login_at = ? WHERE id = ?").bind(now, row.id).run();
      }

      const resp = {
        token: sess.token,
        expiresAt: sess.expires,
        user: userPublic(row),
        authScheme: finalScheme,
        upgradedToZk1: Boolean(upgradeToZk1Secret),
      };
      if (newDeviceToken !== null) {
        resp.deviceToken = newDeviceToken;
        resp.deviceExpiresAt = newDeviceExpires;
      }
      return jsonResponse(200, resp);
    }

    if (route === "logout") {
      if (method !== "POST") throw new ApiError(405, "method not allowed");
      const { user, tokenHash: th } = await requireUser(db, request);
      await db.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(th).run();
      return jsonResponse(200, { ok: true, user: user.username });
    }

    if (route === "me" && method === "GET") {
      const { user } = await requireUser(db, request);
      const now = isoNow();
      const [recRow, vaultRow, totpRow, devCount, entryCount] = await Promise.all([
        db.prepare("SELECT 1 FROM recovery WHERE user_id = ?").bind(user.id).first(),
        db.prepare("SELECT version, updated_at FROM vaults WHERE user_id = ?").bind(user.id).first(),
        db.prepare("SELECT enabled, recovery_hashes FROM totp WHERE user_id = ?").bind(user.id).first(),
        db.prepare("SELECT COUNT(*) AS cnt FROM trusted_devices WHERE user_id = ? AND expires_at > ?").bind(user.id, now).first(),
        db.prepare("SELECT COUNT(*) AS cnt FROM entries WHERE user_id = ?").bind(user.id).first(),
      ]);
      const totpEnabled = Boolean(totpRow && totpRow.enabled);
      let backupRem = 0;
      if (totpEnabled) {
        try { backupRem = JSON.parse(totpRow.recovery_hashes || "[]").length; } catch { backupRem = 0; }
      }
      return jsonResponse(200, {
        user: userPublic(user),
        stats: {
          entries: Number(entryCount?.cnt || 0),
          sessionDays: SESSION_DAYS,
          allowRegister: await isRegisterAllowed(db, env),
          hasRecovery: Boolean(recRow),
          hasVault: Boolean(vaultRow),
          vaultVersion: vaultRow ? Number(vaultRow.version) : 0,
          vaultUpdatedAt: vaultRow ? vaultRow.updated_at : null,
          totpEnabled,
          totpBackupRemaining: backupRem,
          trustedDevices: Number(devCount?.cnt || 0),
          trustedDeviceDays: TRUSTED_DEVICE_DAYS,
          authScheme: user.auth_scheme || "legacy",
        },
      });
    }

    if (route === "totp/setup") {
      if (method !== "POST") throw new ApiError(405, "method not allowed");
      const { user } = await requireUser(db, request);
      const existing = await db.prepare("SELECT enabled FROM totp WHERE user_id = ?").bind(user.id).first();
      if (existing && existing.enabled) throw new ApiError(400, "已开启两步验证，请先关闭后再重新绑定");
      const secret = generateTotpSecret();
      const now = isoNow();
      await db
        .prepare(
          "INSERT INTO totp(user_id, secret, enabled, recovery_hashes, updated_at) VALUES(?,?,0,'[]',?) " +
          "ON CONFLICT(user_id) DO UPDATE SET secret = excluded.secret, enabled = 0, recovery_hashes = '[]', updated_at = excluded.updated_at"
        )
        .bind(user.id, secret, now)
        .run();
      const uri = makeOtpauthUri("memory.net.ai", user.username, secret);
      const svg = qrSvg(uri, { pixelSize: 200 });
      return jsonResponse(200, { secret, otpauthUri: uri, qrSvg: svg, issuer: "memory.net.ai", account: user.username });
    }

    if (route === "totp/enable") {
      if (method !== "POST") throw new ApiError(405, "method not allowed");
      const { user } = await requireUser(db, request);
      const data = await readJson(request);
      const code = String(data.code || "").trim();
      const row = await db.prepare("SELECT * FROM totp WHERE user_id = ?").bind(user.id).first();
      if (!row) throw new ApiError(400, "请先生成两步验证二维码");
      if (row.enabled) throw new ApiError(400, "两步验证已经开启");
      const step = await verifyTotpCode(row.secret, code, { window: 1 });
      if (step === null) throw new ApiError(400, "验证码不正确，请核对手机/验证器时间后重试");
      const { plains, hashes } = await generateBackupCodes(8);
      const now = isoNow();
      const nowSec = Math.floor(Date.now() / 1000);
      await db.batch([
        db.prepare("UPDATE totp SET enabled = 1, recovery_hashes = ?, updated_at = ? WHERE user_id = ?")
          .bind(JSON.stringify(hashes), now, user.id),
        db.prepare("INSERT OR IGNORE INTO used_totp(user_id, step, used_at) VALUES(?,?,?)")
          .bind(user.id, step, nowSec),
      ]);
      return jsonResponse(200, { ok: true, totpEnabled: true, backupCodes: plains });
    }

    if (route === "totp/disable") {
      if (method !== "POST") throw new ApiError(405, "method not allowed");
      const { user } = await requireUser(db, request);
      const data = await readJson(request);
      const password = String(data.password || "");
      const legacyPw = String(data.legacyPassword || "");
      const code = String(data.code || "").trim();
      let pwOk = await verifyPassword(password, user.password_hash);
      if (!pwOk && (user.auth_scheme || "legacy") === "legacy" && legacyPw) {
        pwOk = await verifyPassword(legacyPw, user.password_hash);
      }
      if (!pwOk) throw new ApiError(400, "当前密码不正确");
      const row = await db.prepare("SELECT * FROM totp WHERE user_id = ? AND enabled = 1").bind(user.id).first();
      if (!row) throw new ApiError(400, "当前未开启两步验证");
      if (!(await verifyUserTotpOrBackup(db, user.id, row, code))) {
        throw new ApiError(400, "两步验证码或备用恢复码不正确");
      }
      await db.batch([
        db.prepare("DELETE FROM totp WHERE user_id = ?").bind(user.id),
        db.prepare("DELETE FROM trusted_devices WHERE user_id = ?").bind(user.id),
      ]);
      return jsonResponse(200, { ok: true, totpEnabled: false });
    }

    if (route === "devices") {
      if (method !== "GET") throw new ApiError(405, "method not allowed");
      const { user } = await requireUser(db, request);
      const now = isoNow();
      await db.prepare("DELETE FROM trusted_devices WHERE expires_at <= ?").bind(now).run();
      const { results } = await db
        .prepare("SELECT token_hash, label, created_at, last_used_at, expires_at FROM trusted_devices WHERE user_id = ? AND expires_at > ? ORDER BY last_used_at DESC")
        .bind(user.id, now)
        .all();
      return jsonResponse(200, {
        devices: results.map((r) => ({
          id: r.token_hash,
          label: r.label,
          createdAt: r.created_at,
          lastUsedAt: r.last_used_at,
          expiresAt: r.expires_at,
        })),
        trustedDays: TRUSTED_DEVICE_DAYS,
      });
    }

    if (route === "devices/revoke") {
      if (method !== "POST") throw new ApiError(405, "method not allowed");
      const { user } = await requireUser(db, request);
      const data = await readJson(request);
      if (data.all) {
        const r = await db.prepare("DELETE FROM trusted_devices WHERE user_id = ?").bind(user.id).run();
        return jsonResponse(200, { ok: true, revokedCount: r.meta.changes || 0 });
      }
      const devId = String(data.id || "").trim();
      if (!devId) throw new ApiError(400, "缺少 id");
      const r = await db
        .prepare("DELETE FROM trusted_devices WHERE token_hash = ? AND user_id = ?")
        .bind(devId, user.id)
        .run();
      return jsonResponse(200, { ok: true, revoked: (r.meta.changes || 0) > 0 });
    }

    if (route === "vault") {
      const { user } = await requireUser(db, request);
      if (method === "GET") {
        const row = await db.prepare("SELECT envelope, version, updated_at FROM vaults WHERE user_id = ?").bind(user.id).first();
        if (!row) return jsonResponse(200, { vault: null, version: 0, updatedAt: null });
        let envObj;
        try { envObj = JSON.parse(row.envelope); } catch { throw new ApiError(500, "密码本数据损坏"); }
        return jsonResponse(200, { vault: envObj, version: Number(row.version), updatedAt: row.updated_at });
      }
      if (method === "PUT" || method === "POST") {
        const data = await readJson(request);
        const clean = validateVaultEnvelope(data.envelope);
        let expected = null;
        if (data.expectedVersion !== undefined && data.expectedVersion !== null) {
          expected = Number(data.expectedVersion);
          if (!Number.isInteger(expected)) throw new ApiError(400, "expectedVersion 必须是整数");
        }
        const now = isoNow();
        clean.updated_at = now;
        const row = await db.prepare("SELECT version FROM vaults WHERE user_id = ?").bind(user.id).first();
        const current = row ? Number(row.version) : 0;
        if (expected !== null && expected !== current) {
          return jsonResponse(409, {
            error: "云端密码本已在其他设备更新，请先拉取最新版本再保存",
            version: current,
          });
        }
        const nextVer = current + 1;
        await db
          .prepare(
            "INSERT INTO vaults(user_id, envelope, version, updated_at) VALUES(?,?,?,?) " +
            "ON CONFLICT(user_id) DO UPDATE SET envelope = excluded.envelope, version = excluded.version, updated_at = excluded.updated_at"
          )
          .bind(user.id, JSON.stringify(clean), nextVer, now)
          .run();
        return jsonResponse(200, { ok: true, version: nextVer, updatedAt: now });
      }
      throw new ApiError(405, "method not allowed");
    }

    if (route === "recovery") {
      const { user } = await requireUser(db, request);
      if (method === "GET") {
        const row = await db.prepare("SELECT blob, updated_at FROM recovery WHERE user_id = ?").bind(user.id).first();
        if (!row) return jsonResponse(200, { recovery: null, updatedAt: null });
        let blob;
        try { blob = JSON.parse(row.blob); } catch { throw new ApiError(500, "恢复码记录损坏"); }
        return jsonResponse(200, { recovery: blob, updatedAt: row.updated_at });
      }
      if (method === "POST") {
        const data = await readJson(request);
        const clean = validateRecoveryBlob(data.blob);
        const now = isoNow();
        await db
          .prepare(
            "INSERT INTO recovery(user_id, blob, updated_at) VALUES(?,?,?) " +
            "ON CONFLICT(user_id) DO UPDATE SET blob = excluded.blob, updated_at = excluded.updated_at"
          )
          .bind(user.id, JSON.stringify(clean), now)
          .run();
        return jsonResponse(200, { ok: true, updatedAt: now });
      }
      throw new ApiError(405, "method not allowed");
    }

    if (route === "latest" && method === "GET") {
      const { user } = await requireUser(db, request);
      const rawN = url.searchParams.get("n") ?? "8";
      const n = Number(rawN);
      if (!Number.isInteger(n)) throw new ApiError(400, "n 必须是整数");
      const clamped = Math.max(1, Math.min(n, 50));
      const { items, latestSeq } = await listEntries(db, user.id, { history: false });
      return jsonResponse(200, { items: items.reverse().slice(0, clamped), latestSeq });
    }

    if (route === "entries") {
      if (method !== "GET") throw new ApiError(405, "method not allowed");
      const { user } = await requireUser(db, request);
      const limitRaw = Number(url.searchParams.get("limit") ?? "200");
      if (!Number.isInteger(limitRaw)) {
        throw new ApiError(400, "limit 必须是整数");
      }
      const limit = Math.max(1, Math.min(limitRaw, 500));
      const historyParam = url.searchParams.get("history");
      const afterSeqParam = url.searchParams.get("after_seq");
      if (afterSeqParam !== null && afterSeqParam !== "") {
        const afterSeq = Number(afterSeqParam);
        if (!Number.isInteger(afterSeq) || afterSeq < 0) {
          throw new ApiError(400, "after_seq 必须是非负整数");
        }
        const history = historyParam === null
          ? true
          : ["1", "true", "yes"].includes(historyParam.toLowerCase());
        const res = await listEntriesAfterSeq(db, user.id, afterSeq, { limit, history });
        return jsonResponse(200, res);
      }
      const offsetRaw = Number(url.searchParams.get("offset") ?? "0");
      if (!Number.isInteger(offsetRaw)) {
        throw new ApiError(400, "limit/offset 必须是整数");
      }
      const offset = Math.max(0, offsetRaw);
      const history = ["1", "true", "yes"].includes((historyParam || "0").toLowerCase());
      const { items: all, latestSeq } = await listEntries(db, user.id, { history });
      return jsonResponse(200, { items: all.slice(offset, offset + limit), total: all.length, latestSeq, limit, offset });
    }

    if (route === "search") {
      if (method !== "POST") throw new ApiError(405, "method not allowed");
      await requireUser(db, request);
      throw new ApiError(
        400,
        "端到端加密已启用：服务器只能保存密文，无法搜索。请先用 GET /api/entries 拉取条目，在本地解密后检索。"
      );
    }

    if (route === "remember") {
      if (method !== "POST") throw new ApiError(405, "method not allowed");
      const { user } = await requireUser(db, request);
      const data = await readJson(request);
      const entryId = String(data.id || "").trim();
      if (!UUID_RE.test(entryId)) throw new ApiError(400, "缺少或非法 id（请由客户端生成 uuid）");
      if (["topic", "body", "kind", "assets"].some((k) => k in data)) {
        throw new ApiError(400, "端到端加密模式：请提交加密后的 enc，不要提交明文 topic/body/kind");
      }
      const enc = validateEntryEnvelope(data.enc);
      let supersedes = data.supersedes ?? null;
      if (supersedes !== null) {
        if (typeof supersedes !== "string" || !supersedes.trim()) {
          throw new ApiError(400, "supersedes 必须是记录 id");
        }
        supersedes = supersedes.trim();
      }

      const dup = await db.prepare("SELECT 1 FROM entries WHERE user_id = ? AND id = ?").bind(user.id, entryId).first();
      if (dup) throw new ApiError(400, "记录 id 已存在");
      if (supersedes) {
        const target = await db.prepare("SELECT 1 FROM entries WHERE user_id = ? AND id = ?").bind(user.id, supersedes).first();
        if (!target) throw new ApiError(400, "被纠正的记录不存在");
        const already = await db
          .prepare("SELECT 1 FROM entries WHERE user_id = ? AND supersedes = ?")
          .bind(user.id, supersedes)
          .first();
        if (already) throw new ApiError(400, "该记录已被纠正过，请指向最新版本");
      }

      const last = await db
        .prepare("SELECT hash FROM entries WHERE user_id = ? ORDER BY seq DESC LIMIT 1")
        .bind(user.id)
        .first();
      const prevHash = last ? last.hash : "0".repeat(64);
      const payload = { id: entryId, created_at: isoNow(), supersedes, enc };
      const sha = await chainDigest(prevHash, payload);

      const ins = await db
        .prepare("INSERT INTO entries(user_id, id, payload, supersedes, prev_hash, hash) VALUES(?,?,?,?,?,?)")
        .bind(user.id, entryId, canonicalJson(payload), supersedes, prevHash, sha)
        .run();

      return jsonResponse(200, {
        id: entryId,
        seq: Number(ins.meta?.last_row_id || 0),
        hash: sha,
        backup: null,
        warning: null,
      });
    }

    if (route === "tokens") {
      const { user } = await requireUser(db, request);
      if (method === "GET") {
        const { results } = await db
          .prepare("SELECT token_hash, label, created_at, expires_at FROM sessions WHERE user_id = ? AND label IS NOT NULL AND expires_at > ? ORDER BY created_at DESC")
          .bind(user.id, isoNow())
          .all();
        return jsonResponse(200, {
          tokens: results.map((r) => ({ id: r.token_hash, label: r.label, createdAt: r.created_at, expiresAt: r.expires_at })),
          tokenDays: API_TOKEN_DAYS,
          maxTokens: MAX_API_TOKENS,
        });
      }
      if (method === "POST") {
        const data = await readJson(request);
        const label = String(data.label || "").trim() || "未命名令牌";
        if (label.length > 60) throw new ApiError(400, "令牌名称最长 60 个字符");
        const cntRow = await db
          .prepare("SELECT COUNT(*) AS cnt FROM sessions WHERE user_id = ? AND label IS NOT NULL AND expires_at > ?")
          .bind(user.id, isoNow())
          .first();
        if (Number(cntRow?.cnt || 0) >= MAX_API_TOKENS) {
          throw new ApiError(400, `接入令牌数量已达上限（${MAX_API_TOKENS}），请先吊销不用的令牌`);
        }
        const sess = await createSession(db, user.id, API_TOKEN_DAYS, label);
        return jsonResponse(200, {
          id: sess.tokenHash,
          token: sess.token,
          label,
          expiresAt: sess.expires,
          tokenDays: API_TOKEN_DAYS,
        });
      }
      throw new ApiError(405, "method not allowed");
    }

    if (route === "tokens/revoke") {
      if (method !== "POST") throw new ApiError(405, "method not allowed");
      const { user } = await requireUser(db, request);
      const data = await readJson(request);
      const tokenId = String(data.id || "").trim();
      if (!tokenId) throw new ApiError(400, "缺少 id");
      const r = await db
        .prepare("DELETE FROM sessions WHERE token_hash = ? AND user_id = ? AND label IS NOT NULL")
        .bind(tokenId, user.id)
        .run();
      return jsonResponse(200, { ok: true, revoked: (r.meta.changes || 0) > 0 });
    }

    if (route === "password") {
      if (method !== "POST") throw new ApiError(405, "method not allowed");
      const { user } = await requireUser(db, request);
      const data = await readJson(request);
      const current = String(data.currentPassword || "");
      const legacyCur = String(data.legacyCurrentPassword || "");
      const nextPw = String(data.newPassword || "");
      let curOk = await verifyPassword(current, user.password_hash);
      if (!curOk && (user.auth_scheme || "legacy") === "legacy" && legacyCur) {
        curOk = await verifyPassword(legacyCur, user.password_hash);
      }
      if (!curOk) throw new ApiError(400, "当前密码不正确");
      validateCredentials(user.username, nextPw);
      const nextScheme = data.authScheme === "zk1" && isZk1Secret(nextPw) ? "zk1" : "legacy";
      const nextHash = await hashPassword(nextPw);
      await db.batch([
        db.prepare("UPDATE users SET password_hash = ?, auth_scheme = ? WHERE id = ?").bind(nextHash, nextScheme, user.id),
        db.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id),
        db.prepare("DELETE FROM trusted_devices WHERE user_id = ?").bind(user.id),
      ]);
      const sess = await createSession(db, user.id, SESSION_DAYS, null);
      return jsonResponse(200, { ok: true, token: sess.token, expiresAt: sess.expires, authScheme: nextScheme });
    }

    if (route === "admin/users") {
      if (method === "GET") {
        await requireAdmin(db, request);
        const [usersRes, allowReg] = await Promise.all([
          db
            .prepare(
              "SELECT u.*, " +
              "(SELECT COUNT(*) FROM entries e WHERE e.user_id = u.id) AS entry_count, " +
              "(SELECT enabled FROM totp t WHERE t.user_id = u.id) AS totp_enabled " +
              "FROM users u ORDER BY u.id"
            )
            .all(),
          isRegisterAllowed(db, env),
        ]);
        const nowMs = Date.now();
        const cutoff7d = nowMs - 7 * 86400 * 1000;
        const cutoff30d = nowMs - 30 * 86400 * 1000;
        let disabledUsers = 0;
        let active7d = 0;
        let active30d = 0;
        let totalEntries = 0;
        const users = usersRes.results.map((r) => {
          const disabled = Boolean(r.disabled);
          const entries = Number(r.entry_count || 0);
          if (disabled) disabledUsers += 1;
          totalEntries += entries;
          const seenIso = r.last_login_at || r.created_at;
          const seenMs = seenIso ? Date.parse(seenIso) : NaN;
          if (!disabled && Number.isFinite(seenMs)) {
            if (seenMs >= cutoff7d) active7d += 1;
            if (seenMs >= cutoff30d) active30d += 1;
          }
          return {
            ...userPublic(r),
            disabled,
            entries,
            totpEnabled: Boolean(r.totp_enabled),
          };
        });
        return jsonResponse(200, {
          summary: {
            totalUsers: users.length,
            activeUsers: users.length - disabledUsers,
            disabledUsers,
            active7d,
            active30d,
            totalEntries,
            allowRegister: allowReg,
          },
          users,
        });
      }
      if (method === "POST") {
        const { user: admin } = await requireAdmin(db, request);
        const data = await readJson(request);
        const action = String(data.action || "");
        if (action === "set-register") {
          if (typeof data.allowRegister !== "boolean") {
            throw new ApiError(400, "allowRegister 必须是布尔值");
          }
          const next = await setRegisterAllowed(db, data.allowRegister);
          return jsonResponse(200, { ok: true, allowRegister: next });
        }
        const username = String(data.username || "").trim();
        const target = await db.prepare("SELECT * FROM users WHERE username = ?").bind(username).first();
        if (!target) throw new ApiError(404, "用户不存在");
        if (action === "disable" || action === "enable") {
          if (target.id === admin.id && action === "disable") throw new ApiError(400, "不能停用自己的账号");
          const stmts = [
            db.prepare("UPDATE users SET disabled = ? WHERE id = ?").bind(action === "enable" ? 0 : 1, target.id),
          ];
          if (action === "disable") {
            stmts.push(db.prepare("DELETE FROM sessions WHERE user_id = ?").bind(target.id));
            stmts.push(db.prepare("DELETE FROM trusted_devices WHERE user_id = ?").bind(target.id));
          }
          await db.batch(stmts);
          return jsonResponse(200, { ok: true, username: target.username, disabled: action === "disable" });
        }
        if (action === "reset-password") {
          const nextPw = String(data.password || "");
          validateCredentials(target.username, nextPw);
          const nextScheme = data.authScheme === "zk1" && isZk1Secret(nextPw) ? "zk1" : "legacy";
          const nextHash = await hashPassword(nextPw);
          await db.batch([
            db.prepare("UPDATE users SET password_hash = ?, auth_scheme = ? WHERE id = ?").bind(nextHash, nextScheme, target.id),
            db.prepare("DELETE FROM sessions WHERE user_id = ?").bind(target.id),
            db.prepare("DELETE FROM trusted_devices WHERE user_id = ?").bind(target.id),
          ]);
          return jsonResponse(200, { ok: true, username: target.username, authScheme: nextScheme });
        }
        if (action === "reset-totp") {
          await db.batch([
            db.prepare("DELETE FROM totp WHERE user_id = ?").bind(target.id),
            db.prepare("DELETE FROM trusted_devices WHERE user_id = ?").bind(target.id),
          ]);
          return jsonResponse(200, { ok: true, username: target.username, totpEnabled: false });
        }
        throw new ApiError(400, "未知 action");
      }
      throw new ApiError(405, "method not allowed");
    }

    throw new ApiError(404, "not found");
  } catch (err) {
    if (err instanceof ApiError) {
      return jsonResponse(err.status, { error: err.message, ...(err.extra || {}) });
    }
    console.error(JSON.stringify({ event: "api_error", route, method, error: String(err?.message || err) }));
    return jsonResponse(500, { error: "服务内部错误，请稍后重试" });
  }
}
