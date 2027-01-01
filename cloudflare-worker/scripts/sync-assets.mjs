/**
 * Syncs sanitized memory-hub static assets & skill zip into cloudflare-worker/public/.
 * Zero third-party dependencies (uses Node.js built-in zlib + pure-JS ZIP writer).
 */

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const WORKER_ROOT = path.resolve(HERE, "..");
const HUB_ROOT = path.resolve(WORKER_ROOT, "..", "memory-hub");
const PUBLIC_MEM = path.join(WORKER_ROOT, "public", "memory");
const PUBLIC_DL = path.join(PUBLIC_MEM, "downloads");

fs.mkdirSync(PUBLIC_DL, { recursive: true });

// 1. Copy Web App index.html & Markdown guide
fs.copyFileSync(path.join(HUB_ROOT, "web", "index.html"), path.join(PUBLIC_MEM, "index.html"));
fs.copyFileSync(path.join(HUB_ROOT, "guide", "integration.md"), path.join(PUBLIC_MEM, "guide.md"));

// 2. Build ai-memory-skill.zip from memory-hub/skill/ai-memory/
const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  CRC_TABLE[n] = c >>> 0;
}
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function collectFiles(dir, prefix) {
  let items = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    if (ent.name === "__pycache__" || ent.name.endsWith(".pyc")) continue;
    const full = path.join(dir, ent.name);
    const rel = `${prefix}/${ent.name}`;
    if (ent.isDirectory()) items = items.concat(collectFiles(full, rel));
    else items.push({ full, rel });
  }
  return items;
}

function createZip(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;
  for (const { full, rel } of entries) {
    const raw = fs.readFileSync(full);
    const compressed = zlib.deflateRawSync(raw);
    const nameBuf = Buffer.from(rel, "utf8");
    const crc = crc32(raw);

    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    lh.writeUInt16LE(8, 8);      // deflate
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(compressed.length, 18);
    lh.writeUInt32LE(raw.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    localParts.push(lh, nameBuf, compressed);

    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(0x0800, 8);
    ch.writeUInt16LE(8, 10);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(compressed.length, 20);
    ch.writeUInt32LE(raw.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt32LE(offset, 42);
    centralParts.push(ch, nameBuf);

    offset += lh.length + nameBuf.length + compressed.length;
  }
  const cdBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localParts, cdBuf, eocd]);
}

const skillFiles = collectFiles(path.join(HUB_ROOT, "skill", "ai-memory"), "ai-memory");
const zipBuf = createZip(skillFiles);
fs.writeFileSync(path.join(PUBLIC_DL, "ai-memory-skill.zip"), zipBuf);

console.log(`Synced assets: index.html, guide.md, ai-memory-skill.zip (${skillFiles.length} files, ${zipBuf.length} bytes)`);
