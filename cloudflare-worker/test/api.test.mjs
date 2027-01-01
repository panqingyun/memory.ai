/**
 * End-to-end automated test suite for cloudflare-worker using Node 24's built-in node:sqlite + WebCrypto.
 * Simulates Cloudflare D1 + ASSETS bindings locally with zero external dependencies.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";

import worker from "../src/worker.js";
import { totpAt } from "../src/totp.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..");

function createD1Mock(schemaSql) {
  const raw = new DatabaseSync(":memory:");
  raw.exec("PRAGMA foreign_keys = ON;");
  raw.exec(schemaSql);

  function makeStmt(sql, bound = []) {
    return {
      bind(...args) {
        return makeStmt(sql, args);
      },
      async first() {
        const s = raw.prepare(sql);
        const row = s.get(...bound);
        return row === undefined ? null : row;
      },
      async all() {
        const s = raw.prepare(sql);
        return { results: s.all(...bound) };
      },
      async run() {
        const s = raw.prepare(sql);
        const info = s.run(...bound);
        return { meta: { changes: info.changes, last_row_id: Number(info.lastInsertRowid) } };
      },
      _execSync() {
        const s = raw.prepare(sql);
        const info = s.run(...bound);
        return { meta: { changes: info.changes, last_row_id: Number(info.lastInsertRowid) } };
      },
    };
  }

  return {
    prepare(sql) {
      return makeStmt(sql);
    },
    async batch(stmts) {
      raw.exec("BEGIN");
      try {
        const out = stmts.map((st) => st._execSync());
        raw.exec("COMMIT");
        return out;
      } catch (e) {
        raw.exec("ROLLBACK");
        throw e;
      }
    },
  };
}

function createAssetsMock() {
  const pub = path.join(ROOT, "public");
  return {
    async fetch(req) {
      const u = new URL(req.url);
      const fp = path.join(pub, u.pathname.replace(/^\/+/, ""));
      if (!fs.existsSync(fp) || !fs.statSync(fp).isFile()) return new Response("Not Found", { status: 404 });
      return new Response(fs.readFileSync(fp), { status: 200 });
    },
  };
}

async function req(env, urlPath, { method = "GET", body, token } = {}) {
  const headers = { "CF-Connecting-IP": "203.0.113.10" };
  let payload;
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  if (token) headers["Authorization"] = `Bearer ${token}`;
  const r = await worker.fetch(new Request(`https://memory.net.ai${urlPath}`, { method, headers, body: payload }), env, {});
  const text = await r.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, headers: r.headers, text, json };
}

function b64(len) {
  const b = new Uint8Array(len);
  crypto.getRandomValues(b);
  return Buffer.from(b).toString("base64");
}

async function main() {
  const schemaSql = fs.readFileSync(path.join(ROOT, "schema.sql"), "utf8");
  const env = { DB: createD1Mock(schemaSql), ASSETS: createAssetsMock(), ALLOW_REGISTER: "1" };

  // 1. Public pages & redirects
  const home = await req(env, "/");
  assert.equal(home.status, 200);
  assert.ok(home.text.includes("/memory/"));
  assert.ok(home.text.includes("https://github.com/panqingyun/memory.ai"));

  const redir = await req(env, "/memory");
  assert.equal(redir.status, 301);
  assert.ok(redir.headers.get("Location").endsWith("/memory/"));

  const appPage = await req(env, "/memory/");
  assert.equal(appPage.status, 200);
  assert.ok(appPage.headers.get("Content-Security-Policy").includes("frame-ancestors 'none'"));

  const guideMd = await req(env, "/memory/guide");
  assert.equal(guideMd.status, 200);
  assert.ok(guideMd.headers.get("Content-Type").includes("text/markdown"));

  const zipRes = await worker.fetch(new Request("https://memory.net.ai/memory/downloads/ai-memory-skill.zip"), env, {});
  assert.equal(zipRes.status, 200);
  const zipBytes = new Uint8Array(await zipRes.arrayBuffer());
  assert.equal(zipBytes[0], 0x50); // 'P'
  assert.equal(zipBytes[1], 0x4b); // 'K'

  // 2. Health
  const health = await req(env, "/memory/api/health");
  assert.equal(health.status, 200);
  assert.equal(health.json.ok, true);
  assert.equal(health.json.version, "2.7.0");

  // 3. Register with zk1 + initial vault + accessToken
  const zkSecret = "zk1$" + b64(32);
  const vaultEnv = {
    format: "ai-vault-v1",
    kdf: { alg: "pbkdf2-sha256", iterations: 600000, salt: b64(16) },
    enc: { v: 1, alg: "AES-256-GCM", nonce: b64(12), ct: b64(64) },
  };
  const reg = await req(env, "/memory/api/register", {
    method: "POST",
    body: { username: "alice", password: zkSecret, authScheme: "zk1", vault: vaultEnv, createAccessToken: true },
  });
  assert.equal(reg.status, 201, JSON.stringify(reg.json));
  assert.equal(reg.json.user.isAdmin, true);
  assert.equal(reg.json.vaultVersion, 1);
  assert.ok(reg.json.token && reg.json.accessToken);
  const token = reg.json.token;

  // 4. Reject plaintext remember & test encrypted append + correction + hash chain
  const id1 = crypto.randomUUID();
  const badPlain = await req(env, "/memory/api/remember", {
    method: "POST",
    token,
    body: { id: id1, topic: "plain", body: "nope", kind: "fact" },
  });
  assert.equal(badPlain.status, 400);

  const enc1 = { v: 1, alg: "AES-256-GCM", nonce: b64(12), ct: b64(48) };
  const rem1 = await req(env, "/memory/api/remember", { method: "POST", token, body: { id: id1, enc: enc1 } });
  assert.equal(rem1.status, 200);
  assert.equal(rem1.json.id, id1);
  assert.ok(Number.isInteger(rem1.json.seq) && rem1.json.seq >= 1);
  assert.equal(rem1.json.hash.length, 64);

  const id2 = crypto.randomUUID();
  const rem2 = await req(env, "/memory/api/remember", {
    method: "POST",
    token,
    body: { id: id2, enc: { v: 1, alg: "AES-256-GCM", nonce: b64(12), ct: b64(48) }, supersedes: id1 },
  });
  assert.equal(rem2.status, 200);
  assert.ok(rem2.json.seq > rem1.json.seq);

  // Duplicate supersedes must fail
  const id3 = crypto.randomUUID();
  const dupSup = await req(env, "/memory/api/remember", {
    method: "POST",
    token,
    body: { id: id3, enc: enc1, supersedes: id1 },
  });
  assert.equal(dupSup.status, 400);

  // Latest & entries (history=0 vs 1 + v2.7 after_seq incremental sync)
  const latest = await req(env, "/memory/api/latest?n=8", { token });
  assert.equal(latest.json.items.length, 1);
  assert.equal(latest.json.items[0].id, id2);
  assert.equal(latest.json.latestSeq, rem2.json.seq);

  const allHist = await req(env, "/memory/api/entries?history=1", { token });
  assert.equal(allHist.json.total, 2);
  assert.equal(allHist.json.latestSeq, rem2.json.seq);

  const incPage1 = await req(env, "/memory/api/entries?after_seq=0&limit=1&history=1", { token });
  assert.equal(incPage1.status, 200);
  assert.equal(incPage1.json.afterSeq, 0);
  assert.equal(incPage1.json.items.length, 1);
  assert.equal(incPage1.json.items[0].id, id1);
  assert.equal(incPage1.json.items[0].superseded_by, id2);
  assert.equal(incPage1.json.hasMore, true);
  assert.equal(incPage1.json.nextSeq, rem1.json.seq);
  assert.equal(incPage1.json.latestSeq, rem2.json.seq);

  const incPage2 = await req(env, `/memory/api/entries?after_seq=${incPage1.json.nextSeq}&limit=10&history=1`, { token });
  assert.equal(incPage2.status, 200);
  assert.equal(incPage2.json.items.length, 1);
  assert.equal(incPage2.json.items[0].id, id2);
  assert.equal(incPage2.json.hasMore, false);
  assert.equal(incPage2.json.nextSeq, rem2.json.seq);

  const incEmpty = await req(env, `/memory/api/entries?after_seq=${rem2.json.seq}&limit=10&history=1`, { token });
  assert.equal(incEmpty.status, 200);
  assert.equal(incEmpty.json.items.length, 0);
  assert.equal(incEmpty.json.hasMore, false);

  const incActiveOnly = await req(env, "/memory/api/entries?after_seq=0&limit=10&history=0", { token });
  assert.equal(incActiveOnly.status, 200);
  assert.equal(incActiveOnly.json.items.length, 1);
  assert.equal(incActiveOnly.json.items[0].id, id2);

  const incBad = await req(env, "/memory/api/entries?after_seq=-1", { token });
  assert.equal(incBad.status, 400);

  // 5. Vault optimistic locking
  const vGet = await req(env, "/memory/api/vault", { token });
  assert.equal(vGet.json.version, 1);
  const vConflict = await req(env, "/memory/api/vault", {
    method: "PUT",
    token,
    body: { envelope: vaultEnv, expectedVersion: 99 },
  });
  assert.equal(vConflict.status, 409);
  const vOk = await req(env, "/memory/api/vault", {
    method: "PUT",
    token,
    body: { envelope: vaultEnv, expectedVersion: 1 },
  });
  assert.equal(vOk.status, 200);
  assert.equal(vOk.json.version, 2);

  // 6. Recovery blob
  const recSet = await req(env, "/memory/api/recovery", {
    method: "POST",
    token,
    body: { blob: { v: 1, alg: "AES-256-GCM", nonce: b64(12), ct: b64(48) } },
  });
  assert.equal(recSet.status, 200);
  const recGet = await req(env, "/memory/api/recovery", { token });
  assert.equal(recGet.json.recovery.alg, "AES-256-GCM");

  // 7. TOTP 2FA setup -> enable -> login with TOTP + rememberDevice -> deviceToken skip -> disable
  const setup = await req(env, "/memory/api/totp/setup", { method: "POST", token });
  assert.equal(setup.status, 200);
  assert.ok(setup.json.qrSvg.startsWith("<svg "));
  const step = Math.floor(Date.now() / 1000 / 30);
  const code = await totpAt(setup.json.secret, step);
  const en = await req(env, "/memory/api/totp/enable", { method: "POST", token, body: { code } });
  assert.equal(en.status, 200);
  assert.equal(en.json.backupCodes.length, 8);

  const loginNeed2fa = await req(env, "/memory/api/login", {
    method: "POST",
    body: { username: "alice", password: zkSecret, authScheme: "zk1" },
  });
  assert.equal(loginNeed2fa.status, 401);
  assert.equal(loginNeed2fa.json.code, "totp_required");

  const loginBackup = await req(env, "/memory/api/login", {
    method: "POST",
    body: {
      username: "alice",
      password: zkSecret,
      authScheme: "zk1",
      totpCode: en.json.backupCodes[0],
      rememberDevice: true,
      deviceLabel: "TestPC",
    },
  });
  assert.equal(loginBackup.status, 200);
  assert.ok(loginBackup.json.deviceToken);

  const loginTrusted = await req(env, "/memory/api/login", {
    method: "POST",
    body: {
      username: "alice",
      password: zkSecret,
      authScheme: "zk1",
      deviceToken: loginBackup.json.deviceToken,
    },
  });
  assert.equal(loginTrusted.status, 200);

  const devs = await req(env, "/memory/api/devices", { token });
  assert.equal(devs.json.devices.length, 1);

  const dis = await req(env, "/memory/api/totp/disable", {
    method: "POST",
    token,
    body: { password: zkSecret, code: en.json.backupCodes[1] },
  });
  assert.equal(dis.status, 200);

  // 8. API tokens & admin
  const tokList = await req(env, "/memory/api/tokens", { token });
  assert.equal(tokList.json.tokens.length, 1);
  const tokNew = await req(env, "/memory/api/tokens", { method: "POST", token, body: { label: "CI" } });
  assert.equal(tokNew.status, 200);
  const meWithTok = await req(env, "/memory/api/me", { token: tokNew.json.token });
  assert.equal(meWithTok.status, 200);
  assert.equal(meWithTok.json.stats.entries, 2);

  const adminUsers = await req(env, "/memory/api/admin/users", { token });
  assert.equal(adminUsers.status, 200);
  assert.equal(adminUsers.json.users.length, 1);
  assert.equal(adminUsers.json.summary.totalUsers, 1);
  assert.equal(adminUsers.json.summary.activeUsers, 1);
  assert.equal(adminUsers.json.summary.active7d, 1);
  assert.equal(adminUsers.json.summary.totalEntries, 2);
  assert.equal(adminUsers.json.summary.allowRegister, true);

  // Admin toggle registration off -> register blocked (403) -> toggle on -> register works (201)
  const regOff = await req(env, "/memory/api/admin/users", {
    method: "POST",
    token,
    body: { action: "set-register", allowRegister: false },
  });
  assert.equal(regOff.status, 200);
  assert.equal(regOff.json.allowRegister, false);

  const blockedReg = await req(env, "/memory/api/register", {
    method: "POST",
    body: { username: "bob", password: "zk1$" + b64(32), authScheme: "zk1" },
  });
  assert.equal(blockedReg.status, 403);

  const regOn = await req(env, "/memory/api/admin/users", {
    method: "POST",
    token,
    body: { action: "set-register", allowRegister: true },
  });
  assert.equal(regOn.status, 200);
  assert.equal(regOn.json.allowRegister, true);

  const bobReg = await req(env, "/memory/api/register", {
    method: "POST",
    body: { username: "bob", password: "zk1$" + b64(32), authScheme: "zk1" },
  });
  assert.equal(bobReg.status, 201);
  const adminUsersAfter = await req(env, "/memory/api/admin/users", { token });
  assert.equal(adminUsersAfter.json.summary.totalUsers, 2);
  assert.equal(adminUsersAfter.json.summary.active7d, 2);

  // 9. Password change invalidates old tokens
  const newZk = "zk1$" + b64(32);
  const pwChg = await req(env, "/memory/api/password", {
    method: "POST",
    token,
    body: { currentPassword: zkSecret, newPassword: newZk, authScheme: "zk1" },
  });
  assert.equal(pwChg.status, 200);
  const oldCheck = await req(env, "/memory/api/me", { token });
  assert.equal(oldCheck.status, 401);
  const newCheck = await req(env, "/memory/api/me", { token: pwChg.json.token });
  assert.equal(newCheck.status, 200);

  console.log("ALL 10 E2E TEST SUITES PASSED (0 failures)");
}

main().catch((err) => {
  console.error("TEST FAILED:", err);
  process.exit(1);
});
