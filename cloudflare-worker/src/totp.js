/**
 * Pure-JS RFC 6238 TOTP + ISO/IEC 18004 QR Code SVG generator for Cloudflare Workers.
 * Zero third-party dependencies. Direct port of memory-hub/totp_qr.py.
 */

import { bytesToHex, constantTimeEqual, sha256Bytes, sha256Hex } from "./crypto.js";

const TE = new TextEncoder();
const TOTP_STEP = 30;
const TOTP_DIGITS = 6;
const B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BACKUP_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

export function generateTotpSecret(numBytes = 20) {
  const raw = new Uint8Array(numBytes);
  crypto.getRandomValues(raw);
  let bits = 0;
  let value = 0;
  let out = "";
  for (let i = 0; i < raw.length; i++) {
    value = (value << 8) | raw[i];
    bits += 8;
    while (bits >= 5) {
      out += B32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function decodeBase32(secret) {
  const cleaned = String(secret || "").toUpperCase().replace(/[^A-Z2-7]/g, "");
  const out = [];
  let bits = 0;
  let value = 0;
  for (let i = 0; i < cleaned.length; i++) {
    const idx = B32_ALPHABET.indexOf(cleaned[i]);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export async function totpAt(secret, stepIndex, digits = TOTP_DIGITS) {
  const keyBytes = decodeBase32(secret);
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const msg = new Uint8Array(8);
  const view = new DataView(msg.buffer);
  view.setBigUint64(0, BigInt(stepIndex), false);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const offset = sig[sig.length - 1] & 0x0f;
  const codeInt =
    (((sig[offset] & 0x7f) << 24) |
      ((sig[offset + 1] & 0xff) << 16) |
      ((sig[offset + 2] & 0xff) << 8) |
      (sig[offset + 3] & 0xff)) %
    10 ** digits;
  return String(codeInt).padStart(digits, "0");
}

export async function verifyTotpCode(secret, code, { nowSec = Date.now() / 1000, window = 1 } = {}) {
  const cleaned = String(code || "").replace(/\D/g, "");
  if (cleaned.length !== TOTP_DIGITS) return null;
  const targetBytes = TE.encode(cleaned);
  const currentStep = Math.floor(nowSec / TOTP_STEP);
  for (let delta = -window; delta <= window; delta++) {
    const step = currentStep + delta;
    if (step < 0) continue;
    const expected = await totpAt(secret, step);
    if (constantTimeEqual(TE.encode(expected), targetBytes)) {
      return step;
    }
  }
  return null;
}

export function makeOtpauthUri(issuer, account, secret) {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  return `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=${TOTP_DIGITS}&period=${TOTP_STEP}`;
}

export async function generateBackupCodes(count = 8) {
  const plains = [];
  const hashes = [];
  for (let i = 0; i < count; i++) {
    const rnd = new Uint8Array(8);
    crypto.getRandomValues(rnd);
    let raw = "";
    for (let j = 0; j < 8; j++) raw += BACKUP_ALPHABET[rnd[j] % BACKUP_ALPHABET.length];
    const code = `${raw.slice(0, 4)}-${raw.slice(4)}`;
    const saltBytes = new Uint8Array(8);
    crypto.getRandomValues(saltBytes);
    const salt = bytesToHex(saltBytes);
    const digest = await sha256Hex(`${salt}:${raw}`);
    plains.push(code);
    hashes.push(`${salt}$${digest}`);
  }
  return { plains, hashes };
}

export async function consumeBackupCode(code, hashes) {
  const norm = String(code || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
  if (norm.length !== 8 || !Array.isArray(hashes)) return { ok: false, remaining: hashes || [] };
  for (let i = 0; i < hashes.length; i++) {
    const entry = hashes[i];
    if (typeof entry !== "string" || !entry.includes("$")) continue;
    const [salt, expectedHex] = entry.split("$", 2);
    const actualBytes = await sha256Bytes(`${salt}:${norm}`);
    const expectedBytes = TE.encode(expectedHex);
    const actualHexBytes = TE.encode(bytesToHex(actualBytes));
    if (constantTimeEqual(actualHexBytes, expectedBytes)) {
      return { ok: true, remaining: [...hashes.slice(0, i), ...hashes.slice(i + 1)] };
    }
  }
  return { ok: false, remaining: hashes };
}

// --------------------------------------------------------------------------- ISO/IEC 18004 QR (ECC-L, v1..v10)
const QR_L_SPEC = {
  1:  [26,  7,  1, 19, 0,  0, []],
  2:  [44,  10, 1, 34, 0,  0, [6, 18]],
  3:  [70,  15, 1, 55, 0,  0, [6, 22]],
  4:  [100, 20, 1, 80, 0,  0, [6, 26]],
  5:  [134, 26, 1, 108, 0, 0, [6, 30]],
  6:  [172, 18, 2, 68, 0,  0, [6, 34]],
  7:  [196, 20, 2, 78, 0,  0, [6, 22, 38]],
  8:  [242, 24, 2, 97, 0,  0, [6, 24, 42]],
  9:  [292, 30, 2, 116, 0, 0, [6, 26, 46]],
  10: [346, 18, 2, 68, 2, 69, [6, 28, 50]],
};

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
}

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGenerator(degree) {
  let poly = [1];
  for (let i = 0; i < degree; i++) {
    const nxt = new Array(poly.length + 1).fill(0);
    for (let j = 0; j < poly.length; j++) {
      nxt[j] ^= poly[j];
      nxt[j + 1] ^= gfMul(poly[j], GF_EXP[i]);
    }
    poly = nxt;
  }
  return poly;
}

function rsEncode(data, ecLen) {
  const gen = rsGenerator(ecLen);
  const rem = data.concat(new Array(ecLen).fill(0));
  for (let i = 0; i < data.length; i++) {
    const coef = rem[i];
    if (coef !== 0) {
      for (let j = 1; j < gen.length; j++) {
        rem[i + j] ^= gfMul(gen[j], coef);
      }
    }
  }
  return rem.slice(data.length);
}

function pickVersion(byteLen) {
  for (let v = 1; v <= 10; v++) {
    const [, , g1b, g1d, g2b, g2d] = QR_L_SPEC[v];
    const capBytes = g1b * g1d + g2b * g2d;
    const headerBits = 4 + (v <= 9 ? 8 : 16);
    if (headerBits + byteLen * 8 <= capBytes * 8) return v;
  }
  throw new Error("QR payload too long for versions 1-10");
}

function encodeCodewords(payload, version) {
  const [, ecLen, g1b, g1d, g2b, g2d] = QR_L_SPEC[version];
  const totalData = g1b * g1d + g2b * g2d;
  const bits = [];
  const push = (val, width) => {
    for (let s = width - 1; s >= 0; s--) bits.push((val >>> s) & 1);
  };
  push(0b0100, 4);
  push(payload.length, version <= 9 ? 8 : 16);
  for (const b of payload) push(b, 8);
  const term = Math.min(4, totalData * 8 - bits.length);
  for (let i = 0; i < term; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);

  const dataBytes = [];
  for (let i = 0; i < bits.length; i += 8) {
    let val = 0;
    for (let j = 0; j < 8; j++) val = (val << 1) | bits[i + j];
    dataBytes.push(val);
  }
  const padCycle = [0xec, 0x11];
  let idx = 0;
  while (dataBytes.length < totalData) dataBytes.push(padCycle[idx++ & 1]);

  const blocks = [];
  const ecBlocks = [];
  let pos = 0;
  for (const [count, size] of [[g1b, g1d], [g2b, g2d]]) {
    for (let i = 0; i < count; i++) {
      const blk = dataBytes.slice(pos, pos + size);
      pos += size;
      blocks.push(blk);
      ecBlocks.push(rsEncode(blk, ecLen));
    }
  }
  const out = [];
  const maxData = Math.max(...blocks.map((b) => b.length));
  for (let i = 0; i < maxData; i++) {
    for (const blk of blocks) if (i < blk.length) out.push(blk[i]);
  }
  for (let i = 0; i < ecLen; i++) {
    for (const eblk of ecBlocks) out.push(eblk[i]);
  }
  return out;
}

function formatBits(eccBits, maskId) {
  const data = (eccBits << 3) | maskId;
  let d = data << 10;
  const gen = 0b10100110111;
  for (let i = 4; i >= 0; i--) {
    if (d & (1 << (i + 10))) d ^= gen << i;
  }
  return ((data << 10) | d) ^ 0b101010000010010;
}

function versionBits(version) {
  let d = version << 12;
  const gen = 0b1111100100101;
  for (let i = 5; i >= 0; i--) {
    if (d & (1 << (i + 12))) d ^= gen << i;
  }
  return (version << 12) | d;
}

function maskFn(maskId, r, c) {
  switch (maskId) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
  }
}

function penalty(grid) {
  const n = grid.length;
  let score = 0;
  for (let r = 0; r < n; r++) {
    let runC = grid[r][0], runL = 1;
    for (let c = 1; c < n; c++) {
      if (grid[r][c] === runC) runL++;
      else { if (runL >= 5) score += 3 + (runL - 5); runC = grid[r][c]; runL = 1; }
    }
    if (runL >= 5) score += 3 + (runL - 5);
  }
  for (let c = 0; c < n; c++) {
    let runC = grid[0][c], runL = 1;
    for (let r = 1; r < n; r++) {
      if (grid[r][c] === runC) runL++;
      else { if (runL >= 5) score += 3 + (runL - 5); runC = grid[r][c]; runL = 1; }
    }
    if (runL >= 5) score += 3 + (runL - 5);
  }
  for (let r = 0; r < n - 1; r++) {
    for (let c = 0; c < n - 1; c++) {
      const v = grid[r][c];
      if (v === grid[r][c + 1] && v === grid[r + 1][c] && v === grid[r + 1][c + 1]) score += 3;
    }
  }
  let dark = 0;
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) dark += grid[r][c];
  const pct = Math.floor((dark * 100) / (n * n));
  score += Math.floor(Math.abs(pct - 50) / 5) * 10;
  return score;
}

export function buildQrMatrix(text) {
  const payload = TE.encode(text);
  const version = pickVersion(payload.length);
  const size = 17 + 4 * version;
  const codewords = encodeCodewords(payload, version);

  const base = Array.from({ length: size }, () => new Array(size).fill(-1));
  const func = Array.from({ length: size }, () => new Array(size).fill(false));
  const setFunc = (r, c, val) => { base[r][c] = val; func[r][c] = true; };

  for (const [fr, fc] of [[0, 0], [0, size - 7], [size - 7, 0]]) {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = fr + dr, c = fc + dc;
        if (r >= 0 && r < size && c >= 0 && c < size) {
          const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
          const onBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
          const inCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
          setFunc(r, c, inOuter && (onBorder || inCenter) ? 1 : 0);
        }
      }
    }
  }
  for (let i = 8; i < size - 8; i++) {
    if (!func[6][i]) setFunc(6, i, i % 2 === 0 ? 1 : 0);
    if (!func[i][6]) setFunc(i, 6, i % 2 === 0 ? 1 : 0);
  }
  for (const ar of QR_L_SPEC[version][6]) {
    for (const ac of QR_L_SPEC[version][6]) {
      if (func[ar][ac]) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const m = Math.max(Math.abs(dr), Math.abs(dc));
          setFunc(ar + dr, ac + dc, m === 0 || m === 2 ? 1 : 0);
        }
      }
    }
  }
  setFunc(4 * version + 9, 8, 1);

  for (let i = 0; i < 9; i++) {
    if (!func[8][i]) setFunc(8, i, 0);
    if (!func[i][8]) setFunc(i, 8, 0);
  }
  for (let i = 0; i < 8; i++) {
    setFunc(8, size - 1 - i, 0);
    setFunc(size - 1 - i, 8, 0);
  }
  if (version >= 7) {
    const vb = versionBits(version);
    for (let i = 0; i < 18; i++) {
      const bit = (vb >>> i) & 1;
      const r = Math.floor(i / 3);
      const c = size - 11 + (i % 3);
      setFunc(r, c, bit);
      setFunc(c, r, bit);
    }
  }

  const bitstream = [];
  for (const cw of codewords) {
    for (let s = 7; s >= 0; s--) bitstream.push((cw >>> s) & 1);
  }
  let bi = 0;
  let upward = true;
  for (let col = size - 1; col > 0; col -= 2) {
    if (col === 6) col -= 1;
    for (let idx = 0; idx < size; idx++) {
      const row = upward ? size - 1 - idx : idx;
      for (const dc of [0, -1]) {
        const c = col + dc;
        if (!func[row][c]) {
          base[row][c] = bi < bitstream.length ? bitstream[bi++] : 0;
        }
      }
    }
    upward = !upward;
  }

  const coords1 = [
    [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
    [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
  ];
  const coords2 = [
    [size - 1, 8], [size - 2, 8], [size - 3, 8], [size - 4, 8],
    [size - 5, 8], [size - 6, 8], [size - 7, 8],
    [8, size - 8], [8, size - 7], [8, size - 6], [8, size - 5],
    [8, size - 4], [8, size - 3], [8, size - 2], [8, size - 1],
  ];

  let bestGrid = null;
  let bestScore = Infinity;
  for (let maskId = 0; maskId < 8; maskId++) {
    const grid = base.map((row) => row.slice());
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (!func[r][c] && maskFn(maskId, r, c)) grid[r][c] ^= 1;
      }
    }
    const fb = formatBits(0b01, maskId);
    for (let i = 0; i < 15; i++) {
      const bit = (fb >>> (14 - i)) & 1;
      grid[coords1[i][0]][coords1[i][1]] = bit;
      grid[coords2[i][0]][coords2[i][1]] = bit;
    }
    const sc = penalty(grid);
    if (sc < bestScore) {
      bestScore = sc;
      bestGrid = grid;
    }
  }
  return bestGrid;
}

export function qrSvg(text, { quiet = 4, pixelSize = 200 } = {}) {
  const grid = buildQrMatrix(text);
  const n = grid.length;
  const vb = n + quiet * 2;
  const parts = [];
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (grid[r][c]) parts.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${vb} ${vb}" width="${pixelSize}" height="${pixelSize}" shape-rendering="crispEdges"><rect width="${vb}" height="${vb}" fill="#ffffff"/><path d="${parts.join("")}" fill="#111827"/></svg>`;
}
