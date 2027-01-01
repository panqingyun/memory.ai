#!/usr/bin/env python3
"""Pure-Python stdlib RFC 6238 TOTP + ISO/IEC 18004 QR Code SVG generator.

Zero third-party dependencies. Supports Byte-mode QR Codes Versions 1-10 (ECC-L),
covering up to 271 UTF-8 bytes (more than enough for otpauth://totp/... URIs).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from typing import List, Optional, Tuple
from urllib.parse import quote

# --------------------------------------------------------------------------- RFC 6238 TOTP
TOTP_STEP = 30
TOTP_DIGITS = 6
BACKUP_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"


def generate_totp_secret(num_bytes: int = 20) -> str:
    raw = secrets.token_bytes(num_bytes)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def decode_base32(secret: str) -> bytes:
    cleaned = "".join(secret.strip().upper().split())
    pad = "=" * ((8 - len(cleaned) % 8) % 8)
    return base64.b32decode(cleaned + pad, casefold=True)


def totp_at(secret: str, step_index: int, digits: int = TOTP_DIGITS) -> str:
    key = decode_base32(secret)
    msg = struct.pack(">Q", step_index)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code_int).zfill(digits)


def verify_totp_code(secret: str, code: str, *, now: Optional[float] = None, window: int = 1) -> Optional[int]:
    """Return matching time-step index if valid within +/- window steps, else None."""
    cleaned = "".join(ch for ch in (code or "") if ch.isdigit())
    if len(cleaned) != TOTP_DIGITS:
        return None
    ts = time.time() if now is None else float(now)
    current_step = int(ts // TOTP_STEP)
    for delta in range(-window, window + 1):
        step = current_step + delta
        if step < 0:
            continue
        if hmac.compare_digest(totp_at(secret, step), cleaned):
            return step
    return None


def make_otpauth_uri(issuer: str, account: str, secret: str) -> str:
    label = f"{quote(issuer, safe='')}:{quote(account, safe='')}"
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer, safe='')}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP}"


def generate_backup_codes(count: int = 8) -> Tuple[List[str], List[str]]:
    """Return (plain_codes, salted_sha256_hashes)."""
    plains: List[str] = []
    hashes: List[str] = []
    for _ in range(count):
        raw = "".join(secrets.choice(BACKUP_ALPHABET) for _ in range(8))
        code = f"{raw[:4]}-{raw[4:]}"
        salt = secrets.token_hex(8)
        digest = hashlib.sha256((salt + ":" + raw).encode("utf-8")).hexdigest()
        plains.append(code)
        hashes.append(f"{salt}${digest}")
    return plains, hashes


def consume_backup_code(code: str, hashes: List[str]) -> Tuple[bool, List[str]]:
    """If code matches one of hashes, return (True, remaining_hashes)."""
    norm = "".join(ch for ch in (code or "").upper() if ch.isalnum())
    if len(norm) != 8:
        return False, hashes
    for idx, entry in enumerate(hashes):
        if "$" not in entry:
            continue
        salt, expected = entry.split("$", 1)
        actual = hashlib.sha256((salt + ":" + norm).encode("utf-8")).hexdigest()
        if hmac.compare_digest(actual, expected):
            return True, hashes[:idx] + hashes[idx + 1:]
    return False, hashes


# --------------------------------------------------------------------------- ISO/IEC 18004 QR Code (ECC-L, v1..v10)
# Table: version -> (total_codewords, ec_per_block, group1_blocks, group1_data, group2_blocks, group2_data, align_coords)
_QR_L_SPEC = {
    1:  (26,  7,  1, 19, 0,  0, []),
    2:  (44,  10, 1, 34, 0,  0, [6, 18]),
    3:  (70,  15, 1, 55, 0,  0, [6, 22]),
    4:  (100, 20, 1, 80, 0,  0, [6, 26]),
    5:  (134, 26, 1, 108, 0, 0, [6, 30]),
    6:  (172, 18, 2, 68, 0,  0, [6, 34]),
    7:  (196, 20, 2, 78, 0,  0, [6, 22, 38]),
    8:  (242, 24, 2, 97, 0,  0, [6, 24, 42]),
    9:  (292, 30, 2, 116, 0, 0, [6, 26, 46]),
    10: (346, 18, 2, 68, 2, 69, [6, 28, 50]),
}

# Precomputed GF(256) with primitive polynomial 0x11D
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree: int) -> List[int]:
    poly = [1]
    for i in range(degree):
        factor = [1, _GF_EXP[i]]
        nxt = [0] * (len(poly) + 1)
        for j, p in enumerate(poly):
            nxt[j] ^= _gf_mul(p, factor[0])
            nxt[j + 1] ^= _gf_mul(p, factor[1])
        poly = nxt
    return poly


def _rs_encode(data: List[int], ec_len: int) -> List[int]:
    gen = _rs_generator(ec_len)
    rem = list(data) + [0] * ec_len
    for i in range(len(data)):
        coef = rem[i]
        if coef != 0:
            for j in range(1, len(gen)):
                rem[i + j] ^= _gf_mul(gen[j], coef)
    return rem[len(data):]


def _pick_version(byte_len: int) -> int:
    for v in range(1, 11):
        _tot, _ec, g1b, g1d, g2b, g2d, _al = _QR_L_SPEC[v]
        cap_bytes = g1b * g1d + g2b * g2d
        # Byte mode: 4-bit mode + (8 if v<=9 else 16)-bit length + payload
        header_bits = 4 + (8 if v <= 9 else 16)
        if header_bits + byte_len * 8 <= cap_bytes * 8:
            return v
    raise ValueError("QR payload too long for versions 1-10")


def _encode_codewords(payload: bytes, version: int) -> List[int]:
    _tot, ec_len, g1b, g1d, g2b, g2d, _al = _QR_L_SPEC[version]
    total_data = g1b * g1d + g2b * g2d

    bits: List[int] = []

    def push(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    push(0b0100, 4)  # Byte mode
    push(len(payload), 8 if version <= 9 else 16)
    for b in payload:
        push(b, 8)
    # Terminator (up to 4 zero bits)
    term = min(4, total_data * 8 - len(bits))
    bits.extend([0] * term)
    # Pad to byte boundary
    while len(bits) % 8 != 0:
        bits.append(0)

    data_bytes = [
        int("".join(str(b) for b in bits[i:i + 8]), 2)
        for i in range(0, len(bits), 8)
    ]
    pad_cycle = (0xEC, 0x11)
    idx = 0
    while len(data_bytes) < total_data:
        data_bytes.append(pad_cycle[idx & 1])
        idx += 1

    # Split into blocks and compute RS ECC
    blocks: List[List[int]] = []
    ec_blocks: List[List[int]] = []
    pos = 0
    for count, size in ((g1b, g1d), (g2b, g2d)):
        for _ in range(count):
            blk = data_bytes[pos:pos + size]
            pos += size
            blocks.append(blk)
            ec_blocks.append(_rs_encode(blk, ec_len))

    # Interleave data then ECC
    out: List[int] = []
    max_data = max(len(b) for b in blocks)
    for i in range(max_data):
        for blk in blocks:
            if i < len(blk):
                out.append(blk[i])
    for i in range(ec_len):
        for eblk in ec_blocks:
            out.append(eblk[i])
    return out


def _format_bits(ecc_bits: int, mask_id: int) -> int:
    # ECC-L = 0b01
    data = (ecc_bits << 3) | mask_id
    d = data << 10
    gen = 0b10100110111
    for i in range(4, -1, -1):
        if d & (1 << (i + 10)):
            d ^= gen << i
    return ((data << 10) | d) ^ 0b101010000010010


def _version_bits(version: int) -> int:
    d = version << 12
    gen = 0b1111100100101
    for i in range(5, -1, -1):
        if d & (1 << (i + 12)):
            d ^= gen << i
    return (version << 12) | d


def _mask_fn(mask_id: int, r: int, c: int) -> bool:
    if mask_id == 0:
        return (r + c) % 2 == 0
    if mask_id == 1:
        return r % 2 == 0
    if mask_id == 2:
        return c % 3 == 0
    if mask_id == 3:
        return (r + c) % 3 == 0
    if mask_id == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask_id == 5:
        return ((r * c) % 2) + ((r * c) % 3) == 0
    if mask_id == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0


def _penalty(grid: List[List[int]]) -> int:
    n = len(grid)
    score = 0
    # Rule 1: 5+ consecutive same color in rows/cols
    for r in range(n):
        run_c = grid[r][0]
        run_l = 1
        for c in range(1, n):
            if grid[r][c] == run_c:
                run_l += 1
            else:
                if run_l >= 5:
                    score += 3 + (run_l - 5)
                run_c = grid[r][c]
                run_l = 1
        if run_l >= 5:
            score += 3 + (run_l - 5)
    for c in range(n):
        run_c = grid[0][c]
        run_l = 1
        for r in range(1, n):
            if grid[r][c] == run_c:
                run_l += 1
            else:
                if run_l >= 5:
                    score += 3 + (run_l - 5)
                run_c = grid[r][c]
                run_l = 1
        if run_l >= 5:
            score += 3 + (run_l - 5)
    # Rule 2: 2x2 blocks
    for r in range(n - 1):
        for c in range(n - 1):
            v = grid[r][c]
            if v == grid[r][c + 1] == grid[r + 1][c] == grid[r + 1][c + 1]:
                score += 3
    # Rule 4: balance
    dark = sum(sum(row) for row in grid)
    pct = (dark * 100) // (n * n)
    score += (abs(pct - 50) // 5) * 10
    return score


def build_qr_matrix(text: str) -> List[List[int]]:
    payload = text.encode("utf-8")
    version = _pick_version(len(payload))
    size = 17 + 4 * version
    codewords = _encode_codewords(payload, version)

    base = [[-1] * size for _ in range(size)]
    func = [[False] * size for _ in range(size)]

    def set_func(r: int, c: int, val: int) -> None:
        base[r][c] = val
        func[r][c] = True

    # Finder patterns + separators
    for fr, fc in ((0, 0), (0, size - 7), (size - 7, 0)):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = fr + dr, fc + dc
                if 0 <= r < size and 0 <= c < size:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6
                    on_border = dr in (0, 6) or dc in (0, 6)
                    in_center = 2 <= dr <= 4 and 2 <= dc <= 4
                    set_func(r, c, 1 if (in_outer and (on_border or in_center)) else 0)

    # Timing patterns
    for i in range(8, size - 8):
        if not func[6][i]:
            set_func(6, i, 1 if i % 2 == 0 else 0)
        if not func[i][6]:
            set_func(i, 6, 1 if i % 2 == 0 else 0)

    # Alignment patterns
    coords = _QR_L_SPEC[version][6]
    for ar in coords:
        for ac in coords:
            if func[ar][ac]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    val = 1 if (max(abs(dr), abs(dc)) in (0, 2)) else 0
                    set_func(ar + dr, ac + dc, val)

    # Dark module
    set_func(4 * version + 9, 8, 1)

    # Reserve format info areas
    for i in range(9):
        if not func[8][i]:
            set_func(8, i, 0)
        if not func[i][8]:
            set_func(i, 8, 0)
    for i in range(8):
        set_func(8, size - 1 - i, 0)
        set_func(size - 1 - i, 8, 0)

    # Version info (v >= 7)
    if version >= 7:
        vbits = _version_bits(version)
        for i in range(18):
            bit = (vbits >> i) & 1
            r = i // 3
            c = size - 11 + (i % 3)
            set_func(r, c, bit)
            set_func(c, r, bit)

    # Place data bits in upward/downward zig-zag
    bitstream = [(cw >> shift) & 1 for cw in codewords for shift in range(7, -1, -1)]
    bi = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for row in rows:
            for dc in (0, -1):
                c = col + dc
                if not func[row][c]:
                    base[row][c] = bitstream[bi] if bi < len(bitstream) else 0
                    bi += 1
        upward = not upward
        col -= 2

    # Choose best mask (0..7)
    best_grid: Optional[List[List[int]]] = None
    best_score = 10**9
    for mask_id in range(8):
        grid = [row[:] for row in base]
        for r in range(size):
            for c in range(size):
                if not func[r][c] and _mask_fn(mask_id, r, c):
                    grid[r][c] ^= 1
        fb = _format_bits(0b01, mask_id)
        # Format bits placement per ISO/IEC 18004
        # Copy 1 around top-left finder
        coords1 = [
            (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
            (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
        ]
        # Copy 2 along bottom-left & top-right
        coords2 = [
            (size - 1, 8), (size - 2, 8), (size - 3, 8), (size - 4, 8),
            (size - 5, 8), (size - 6, 8), (size - 7, 8),
            (8, size - 8), (8, size - 7), (8, size - 6), (8, size - 5),
            (8, size - 4), (8, size - 3), (8, size - 2), (8, size - 1),
        ]
        for i in range(15):
            bit = (fb >> (14 - i)) & 1
            r1, c1 = coords1[i]
            r2, c2 = coords2[i]
            grid[r1][c1] = bit
            grid[r2][c2] = bit
        sc = _penalty(grid)
        if sc < best_score:
            best_score = sc
            best_grid = grid

    assert best_grid is not None
    return best_grid


def qr_svg(text: str, *, quiet: int = 4, pixel_size: int = 200) -> str:
    grid = build_qr_matrix(text)
    n = len(grid)
    vb = n + quiet * 2
    rects = []
    for r in range(n):
        for c in range(n):
            if grid[r][c]:
                rects.append(f"M{c + quiet},{r + quiet}h1v1h-1z")
    path_d = "".join(rects)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {vb} {vb}" '
        f'width="{pixel_size}" height="{pixel_size}" shape-rendering="crispEdges">'
        f'<rect width="{vb}" height="{vb}" fill="#ffffff"/>'
        f'<path d="{path_d}" fill="#111827"/></svg>'
    )
