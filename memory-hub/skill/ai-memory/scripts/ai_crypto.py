"""AES-256-GCM in pure Python (stdlib only) for the ai-memory CLI.

Implements AES-256 (FIPS 197) and GCM (SP 800-38D) for 12-byte nonces and
16-byte tags. Only used locally to encrypt/decrypt memory content before it
is sent to / received from the memory-hub server; the key never leaves the
running AI/CLI.

Byte-compatible with Node's `crypto` and the browser WebCrypto AES-GCM:
nonce is 12 random bytes, output is ciphertext || 16-byte tag, AAD is passed
separately.
"""
from __future__ import annotations

import hmac


def _xtime(a: int) -> int:
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = _xtime(a)
        b >>= 1
    return p


def _ginv(a: int) -> int:
    if a == 0:
        return 0
    result = 1
    base = a
    exponent = 254
    while exponent:
        if exponent & 1:
            result = _gmul(result, base)
        base = _gmul(base, base)
        exponent >>= 1
    return result


def _make_sbox():
    box = [0] * 256
    for x in range(256):
        y = _ginv(x)
        rot = lambda n: ((y << n) | (y >> (8 - n))) & 0xFF
        box[x] = y ^ rot(1) ^ rot(2) ^ rot(3) ^ rot(4) ^ 0x63
    return box


SBOX = _make_sbox()


def _expand_key(key: bytes):
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    nk = 8
    nr = 14
    words = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        temp = list(words[i - 1])
        if i % nk == 0:
            temp = temp[1:] + temp[:1]
            temp = [SBOX[b] for b in temp]
            temp[0] ^= rcon
            rcon = _xtime(rcon)
        elif i % nk == 4:
            temp = [SBOX[b] for b in temp]
        words.append([words[i - nk][j] ^ temp[j] for j in range(4)])
    return words


def _add_round_key(state, words, round_no):
    for c in range(4):
        for r in range(4):
            state[4 * c + r] ^= words[4 * round_no + c][r]


def _sub_bytes(state):
    return [SBOX[b] for b in state]


def _shift_rows(state):
    out = [0] * 16
    for r in range(4):
        for c in range(4):
            out[4 * c + r] = state[4 * ((c + r) % 4) + r]
    return out


def _mix_columns(state):
    out = [0] * 16
    for c in range(4):
        a0, a1, a2, a3 = state[4 * c:4 * c + 4]
        out[4 * c + 0] = _gmul(a0, 2) ^ _gmul(a1, 3) ^ a2 ^ a3
        out[4 * c + 1] = a0 ^ _gmul(a1, 2) ^ _gmul(a2, 3) ^ a3
        out[4 * c + 2] = a0 ^ a1 ^ _gmul(a2, 2) ^ _gmul(a3, 3)
        out[4 * c + 3] = _gmul(a0, 3) ^ a1 ^ a2 ^ _gmul(a3, 2)
    return out


def _encrypt_block(block: bytes, words) -> bytes:
    state = list(block)
    _add_round_key(state, words, 0)
    for round_no in range(1, 14):
        state = _sub_bytes(state)
        state = _shift_rows(state)
        state = _mix_columns(state)
        _add_round_key(state, words, round_no)
    state = _sub_bytes(state)
    state = _shift_rows(state)
    _add_round_key(state, words, 14)
    return bytes(state)


def _ghash_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ (0xE1 << 120)
        else:
            v >>= 1
    return z


def _ghash(h: int, data: bytes) -> int:
    y = 0
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        if len(block) < 16:
            block = block + b"\x00" * (16 - len(block))
        y = _ghash_mul(y ^ int.from_bytes(block, "big"), h)
    return y


def _pad16(data: bytes) -> bytes:
    return data + b"\x00" * ((16 - len(data) % 16) % 16)


def aes_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    if len(nonce) != 12:
        raise ValueError("nonce must be 12 bytes")
    words = _expand_key(key)
    h = int.from_bytes(_encrypt_block(b"\x00" * 16, words), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    out = bytearray()
    counter = 2  # GCTR starts at inc32(J0)
    for offset in range(0, len(plaintext), 16):
        counter_block = nonce + (counter & 0xFFFFFFFF).to_bytes(4, "big")
        keystream = _encrypt_block(counter_block, words)
        chunk = plaintext[offset:offset + 16]
        out.extend(bytes(a ^ b for a, b in zip(chunk, keystream[:len(chunk)])))
        counter += 1
    ciphertext = bytes(out)
    length_block = (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    s = _ghash(h, _pad16(aad) + _pad16(ciphertext) + length_block)
    tag_mask = int.from_bytes(_encrypt_block(j0, words), "big")
    tag = (s ^ tag_mask).to_bytes(16, "big")
    return ciphertext + tag


def aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext_with_tag: bytes, aad: bytes = b"") -> bytes:
    if len(nonce) != 12:
        raise ValueError("nonce must be 12 bytes")
    if len(ciphertext_with_tag) < 16:
        raise ValueError("ciphertext too short")
    ciphertext, tag = ciphertext_with_tag[:-16], ciphertext_with_tag[-16:]
    words = _expand_key(key)
    h = int.from_bytes(_encrypt_block(b"\x00" * 16, words), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    length_block = (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    s = _ghash(h, _pad16(aad) + _pad16(ciphertext) + length_block)
    expected = (s ^ int.from_bytes(_encrypt_block(j0, words), "big")).to_bytes(16, "big")
    if not hmac.compare_digest(expected, tag):
        raise ValueError("authentication failed (wrong key or corrupted data)")
    plaintext = bytearray()
    counter = 2
    for offset in range(0, len(ciphertext), 16):
        counter_block = nonce + (counter & 0xFFFFFFFF).to_bytes(4, "big")
        keystream = _encrypt_block(counter_block, words)
        chunk = ciphertext[offset:offset + 16]
        plaintext.extend(bytes(a ^ b for a, b in zip(chunk, keystream[:len(chunk)])))
        counter += 1
    return bytes(plaintext)
