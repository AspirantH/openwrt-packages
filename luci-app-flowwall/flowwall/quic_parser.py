"""Zero-Dependency Pure-Python RFC 9001 QUIC v1 / v2 Initial Packet Decryptor.

Inspired by `traffic-analyzer`'s QUIC Initial parser, implemented in 100% pure Python
(only stdlib `hmac`, `hashlib`, `struct`) so it runs natively on OpenWrt `python3-light`
with zero external crypto packages.

Extracts the embedded TLS 1.3 ClientHello (SNI, ALPN, JA3/JA4) directly from UDP/443
QUIC Initial packets without needing DNS!
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from typing import Optional, Tuple

# RFC 9001 (QUIC v1) & RFC 9369 (QUIC v2) fixed Initial salts
QUIC_V1 = 0x00000001
QUIC_V2 = 0x6B3343CF
QUIC_V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
QUIC_V2_SALT = bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9")

# Standard AES S-box & Rcon for 128-bit AES block encryption (needed for QUIC HP & AES-CTR)
_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)
_XTIME = tuple(((i << 1) ^ 0x1B) & 0xFF if (i & 0x80) else (i << 1) for i in range(256))


def _aes128_expand_key(key: bytes) -> list[bytes]:
    w = list(key)
    for i in range(10):
        t0, t1, t2, t3 = w[-4], w[-3], w[-2], w[-1]
        t0, t1, t2, t3 = _SBOX[t1] ^ _RCON[i], _SBOX[t2], _SBOX[t3], _SBOX[t0]
        base = len(w) - 16
        w.extend((w[base] ^ t0, w[base + 1] ^ t1, w[base + 2] ^ t2, w[base + 3] ^ t3))
        for _ in range(3):
            b = len(w) - 16
            w.extend((w[b] ^ w[-4], w[b + 1] ^ w[-3], w[b + 2] ^ w[-2], w[b + 3] ^ w[-1]))
    return [bytes(w[i : i + 16]) for i in range(0, 176, 16)]


def _aes128_encrypt_block(rk: list[bytes], block: bytes) -> bytes:
    sbox = _SBOX
    xt = _XTIME
    s = [block[i] ^ rk[0][i] for i in range(16)]
    for r in range(1, 10):
        # SubBytes + ShiftRows
        s = [
            sbox[s[0]],  sbox[s[5]],  sbox[s[10]], sbox[s[15]],
            sbox[s[4]],  sbox[s[9]],  sbox[s[14]], sbox[s[3]],
            sbox[s[8]],  sbox[s[13]], sbox[s[2]],  sbox[s[7]],
            sbox[s[12]], sbox[s[1]],  sbox[s[6]],  sbox[s[11]],
        ]
        # MixColumns + AddRoundKey
        k = rk[r]
        out = [0] * 16
        for c in range(0, 16, 4):
            a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
            t = a0 ^ a1 ^ a2 ^ a3
            out[c]     = a0 ^ t ^ xt[a0 ^ a1] ^ k[c]
            out[c + 1] = a1 ^ t ^ xt[a1 ^ a2] ^ k[c + 1]
            out[c + 2] = a2 ^ t ^ xt[a2 ^ a3] ^ k[c + 2]
            out[c + 3] = a3 ^ t ^ xt[a3 ^ a0] ^ k[c + 3]
        s = out
    k10 = rk[10]
    return bytes((
        sbox[s[0]] ^ k10[0],  sbox[s[5]] ^ k10[1],  sbox[s[10]] ^ k10[2], sbox[s[15]] ^ k10[3],
        sbox[s[4]] ^ k10[4],  sbox[s[9]] ^ k10[5],  sbox[s[14]] ^ k10[6], sbox[s[3]] ^ k10[7],
        sbox[s[8]] ^ k10[8],  sbox[s[13]] ^ k10[9], sbox[s[2]] ^ k10[10], sbox[s[7]] ^ k10[11],
        sbox[s[12]] ^ k10[12], sbox[s[1]] ^ k10[13], sbox[s[6]] ^ k10[14], sbox[s[11]] ^ k10[15],
    ))


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand_label(secret: bytes, label: bytes, length: int) -> bytes:
    full_label = b"tls13 " + label
    info = struct.pack("!HB", length, len(full_label)) + full_label + b"\x00"
    okm = b""
    t = b""
    ctr = 1
    while len(okm) < length:
        t = hmac.new(secret, t + info + bytes([ctr]), hashlib.sha256).digest()
        okm += t
        ctr += 1
    return okm[:length]


def _read_varint(buf: bytes, pos: int) -> Tuple[int, int]:
    if pos >= len(buf):
        raise ValueError("EOF varint")
    b0 = buf[pos]
    pref = b0 >> 6
    if pref == 0:
        return b0 & 0x3F, pos + 1
    if pref == 1:
        return struct.unpack_from("!H", buf, pos)[0] & 0x3FFF, pos + 2
    if pref == 2:
        return struct.unpack_from("!I", buf, pos)[0] & 0x3FFFFFFF, pos + 4
    return struct.unpack_from("!Q", buf, pos)[0] & 0x3FFFFFFFFFFFFFFF, pos + 8


def extract_quic_client_hello(payload: bytes) -> Optional[bytes]:
    """Decrypt a QUIC v1/v2 Initial packet and return raw TLS ClientHello record bytes (0x16 0x03 0x01 ...)."""
    n = len(payload)
    if n < 64:
        return None
    first = payload[0]
    # Long header (bit 7 = 1) & Fixed bit (bit 6 = 1)
    if (first & 0xC0) != 0xC0:
        return None
    ver = struct.unpack_from("!I", payload, 1)[0]
    pkt_type = (first & 0x30) >> 4
    if ver == QUIC_V1:
        if pkt_type != 0:  # Initial in v1 is 0x00
            return None
        salt = QUIC_V1_SALT
        lbl_key, lbl_iv, lbl_hp = b"quic key", b"quic iv", b"quic hp"
    elif ver == QUIC_V2:
        if pkt_type != 1:  # Initial in v2 is 0x01
            return None
        salt = QUIC_V2_SALT
        lbl_key, lbl_iv, lbl_hp = b"quicv2 key", b"quicv2 iv", b"quicv2 hp"
    else:
        return None

    try:
        pos = 5
        dcid_len = payload[pos]
        pos += 1
        if dcid_len > 20 or pos + dcid_len >= n:
            return None
        dcid = payload[pos : pos + dcid_len]
        pos += dcid_len

        scid_len = payload[pos]
        pos += 1 + scid_len
        if pos >= n:
            return None

        tok_len, pos = _read_varint(payload, pos)
        pos += tok_len
        pkt_len, pos = _read_varint(payload, pos)
        pn_offset = pos
        if pn_offset + 20 > n:
            return None

        # Derive client Initial secrets per RFC 9001 Section 5.2
        init_secret = _hkdf_extract(salt, dcid)
        client_secret = _hkdf_expand_label(init_secret, b"client in", 32)
        key = _hkdf_expand_label(client_secret, lbl_key, 16)
        iv = _hkdf_expand_label(client_secret, lbl_iv, 12)
        hp = _hkdf_expand_label(client_secret, lbl_hp, 16)

        # Header protection removal (sample is 16 bytes at pn_offset + 4)
        sample = payload[pn_offset + 4 : pn_offset + 20]
        mask = _aes128_encrypt_block(_aes128_expand_key(hp), sample)
        unmasked_first = first ^ (mask[0] & 0x0F)
        pn_len = (unmasked_first & 0x03) + 1
        if pn_offset + pn_len + 16 > n:
            return None

        pn_bytes = bytes(payload[pn_offset + i] ^ mask[1 + i] for i in range(pn_len))
        pn = int.from_bytes(pn_bytes, "big")

        # Nonce = IV XOR left-padded packet number
        nonce = bytearray(iv)
        for i in range(pn_len):
            nonce[12 - pn_len + i] ^= pn_bytes[i]

        # Decrypt payload using AES-128-CTR starting at counter=2 (AES-GCM plaintext stream)
        enc_start = pn_offset + pn_len
        enc_end = min(n, pn_offset + pkt_len) - 16  # strip 16-byte GCM tag
        if enc_end <= enc_start:
            return None
        ct = payload[enc_start:enc_end]
        rk = _aes128_expand_key(key)
        pt = bytearray(len(ct))
        ctr = 2
        for off in range(0, len(ct), 16):
            cb = bytes(nonce) + struct.pack("!I", ctr)
            ks = _aes128_encrypt_block(rk, cb)
            chunk_len = min(16, len(ct) - off)
            for j in range(chunk_len):
                pt[off + j] = ct[off + j] ^ ks[j]
            ctr += 1

        # Parse CRYPTO frames (frame type 0x06) inside decrypted QUIC payload
        crypto_chunks: dict[int, bytes] = {}
        fpos = 0
        plen = len(pt)
        while fpos < plen:
            ftype = pt[fpos]
            if ftype == 0x00:  # PADDING
                fpos += 1
                continue
            if ftype == 0x01:  # PING
                fpos += 1
                continue
            if ftype == 0x06:  # CRYPTO
                fpos += 1
                coff, fpos = _read_varint(pt, fpos)
                clen, fpos = _read_varint(pt, fpos)
                if fpos + clen > plen:
                    break
                crypto_chunks[coff] = bytes(pt[fpos : fpos + clen])
                fpos += clen
                continue
            break

        if 0 not in crypto_chunks:
            return None
        # Reassemble contiguous CRYPTO stream from offset 0
        assembled = bytearray()
        cur = 0
        while cur in crypto_chunks:
            c = crypto_chunks[cur]
            assembled.extend(c)
            cur += len(c)

        if len(assembled) < 40 or assembled[0] != 0x01:  # TLS HandshakeType ClientHello = 0x01
            return None
        # Wrap raw TLS Handshake message in a 5-byte TLS record header for `parse_tls_client_hello()`
        return b"\x16\x03\x01" + struct.pack("!H", len(assembled)) + bytes(assembled)
    except Exception:
        return None
