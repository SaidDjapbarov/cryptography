#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from __future__ import annotations

import asyncio
import hashlib
import secrets
from concurrent.futures import ThreadPoolExecutor
from enum import Enum
from typing import List, Optional, Tuple


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

def _chunks(data: bytes, size: int) -> List[bytes]:
    return [data[i:i+size] for i in range(0, len(data), size)]

def _u16(x: int) -> int:
    return x & 0xFFFF

def _parse_hex_bytes(s: str, expected_len: int) -> bytes:
    s = s.strip().lower().replace(" ", "")
    if s.startswith("0x"):
        s = s[2:]
    if len(s) != expected_len * 2:
        raise ValueError(f"Нужна HEX-строка длиной {expected_len*2} символов.")
    return bytes.fromhex(s)

def _derive_key_16_from_string(key_str: str) -> bytes:
    return hashlib.sha256(key_str.encode("utf-8")).digest()[:16]


class Padding(Enum):
    NONE = "none"
    ZEROS = "zeros"
    X923 = "x923"
    PKCS7 = "pkcs7"
    ISO10126 = "iso10126"

def pad(data: bytes, block_size: int, scheme: Padding) -> bytes:
    if scheme == Padding.NONE:
        if len(data) % block_size != 0:
            raise ValueError("Padding=None: длина данных должна быть кратна размеру блока.")
        return data

    r = len(data) % block_size
    need = block_size if r == 0 else (block_size - r)

    if scheme == Padding.ZEROS:
        return data + b"\x00" * need

    if scheme == Padding.X923:
        return data + (b"\x00" * (need - 1)) + bytes([need])

    if scheme == Padding.PKCS7:
        return data + bytes([need]) * need

    if scheme == Padding.ISO10126:
        return data + secrets.token_bytes(need - 1) + bytes([need])

    raise ValueError("unknown padding")

def unpad(data: bytes, block_size: int, scheme: Padding, orig_len: Optional[int] = None) -> bytes:
    if scheme == Padding.NONE:
        return data

    if scheme == Padding.ZEROS:
        if orig_len is not None:
            return data[:orig_len]
        return data.rstrip(b"\x00")

    if len(data) == 0 or len(data) % block_size != 0:
        raise ValueError("Некорректная длина данных для снятия набивки.")

    if scheme == Padding.X923:
        n = data[-1]
        if n < 1 or n > block_size:
            raise ValueError("Некорректный X9.23 padding.")
        return data[:-n]

    if scheme == Padding.PKCS7:
        n = data[-1]
        if n < 1 or n > block_size:
            raise ValueError("Некорректный PKCS7 padding.")
        if data[-n:] != bytes([n]) * n:
            raise ValueError("Некорректный PKCS7 padding.")
        return data[:-n]

    if scheme == Padding.ISO10126:
        n = data[-1]
        if n < 1 or n > block_size:
            raise ValueError("Некорректный ISO10126 padding.")
        return data[:-n]

    raise ValueError("unknown padding")


def gf_mul(a: int, b: int, poly: int) -> int:
    a &= 0xFF
    b &= 0xFF
    poly &= 0x1FF
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        b >>= 1
        a <<= 1
        if a & 0x100:
            a ^= poly
        a &= 0xFF
    return res & 0xFF

def gf_mul_block(rd: bytes, ctr: bytes, poly: int) -> bytes:
    return bytes(gf_mul(r, c, poly) for r, c in zip(rd, ctr))


SBOXES: List[List[int]] = [
    [2,0,0,3,3,1,1,0,0,2,3,0,3,3,2,1,1,2,2,0,0,2,2,3,1,3,3,1,0,1,1,2,
     0,3,1,2,2,2,2,0,3,0,0,3,0,1,3,1,3,1,2,3,3,1,1,2,1,2,2,0,1,0,0,3],
    [3,1,1,3,2,0,2,1,0,3,3,0,1,2,0,2,3,2,1,0,0,1,3,2,2,0,0,3,1,3,2,1,
     0,3,2,2,1,2,3,1,2,1,0,3,3,0,1,0,1,3,2,0,2,1,0,2,3,0,1,1,0,2,3,3],
    [2,3,0,1,3,0,2,3,0,1,1,0,3,0,1,2,1,0,3,2,2,1,1,2,3,2,0,3,0,3,2,1,
     3,1,0,2,0,3,3,0,2,0,3,3,1,2,0,1,3,0,1,3,0,2,2,1,1,3,2,1,2,0,1,2],
    [1,3,3,2,2,3,1,1,0,0,0,3,3,0,2,1,1,0,0,1,2,0,1,2,3,1,2,2,0,2,3,3,
     2,1,0,3,3,0,0,0,2,2,3,1,1,3,3,2,3,3,1,0,1,1,2,3,1,2,0,1,2,0,0,2],
    [0,2,2,3,0,0,1,2,1,0,2,1,3,3,0,1,2,1,1,0,1,3,3,2,3,1,0,3,2,2,3,0,
     0,3,0,2,1,2,3,1,2,1,3,2,1,0,2,3,3,0,3,3,2,0,1,3,0,2,1,0,0,1,2,1],
    [2,2,1,3,2,0,3,0,3,1,0,2,0,3,2,1,0,0,3,1,1,3,0,2,2,0,1,3,1,1,3,2,
     3,0,2,1,3,0,1,2,0,3,2,1,2,3,1,2,1,3,0,2,0,1,2,1,1,0,3,0,3,2,0,3],
    [0,3,3,0,0,3,2,1,3,0,0,3,2,1,3,2,1,2,2,1,3,1,1,2,1,0,2,3,0,2,1,0,
     1,0,0,3,3,3,3,2,2,1,1,0,1,2,2,1,2,3,3,1,0,0,2,3,0,2,1,0,3,1,0,2],
    [3,1,0,3,2,3,0,2,0,2,3,1,3,1,1,0,2,2,3,1,1,0,2,3,1,0,0,2,2,3,1,0,
     1,0,3,1,0,2,1,1,3,0,2,2,2,2,0,3,0,3,0,2,2,3,3,0,3,1,1,1,1,0,2,3],
]

S_IN = [
    [(0,2),(0,5),(1,6),(1,9),(2,11),(2,13)],
    [(0,1),(0,4),(1,7),(1,10),(2,8),(2,14)],
    [(0,3),(0,6),(1,8),(1,13),(2,0),(2,15)],
    [(0,12),(0,14),(1,1),(1,2),(2,4),(2,10)],
    [(0,0),(0,10),(1,3),(1,14),(2,6),(2,12)],
    [(0,7),(0,8),(1,12),(1,15),(2,1),(2,5)],
    [(0,9),(0,15),(1,5),(1,11),(2,2),(2,7)],
    [(0,11),(0,13),(1,0),(1,4),(2,3),(2,9)],
]

BLOCK_SIZE = 8
ROUNDS = 32


def _get_bit16(x: int, bit: int) -> int:
    return (x >> bit) & 1

def _sbox_j(j: int, a: int, b: int, c: int) -> int:
    mapping = S_IN[j-1]
    regs = (a, b, c)
    x = 0
    for k, (ri, bi) in enumerate(mapping):
        x |= (_get_bit16(regs[ri], bi) << k)
    y = SBOXES[j-1][x]
    pos = 2 * (j - 1)
    t = ((y & 1) << pos) | (((y >> 1) & 1) << (pos + 1))
    return t & 0xFFFF

def _split_block_le(block: bytes) -> Tuple[int,int,int,int]:
    x = int.from_bytes(block, "little")
    return (x & 0xFFFF, (x >> 16) & 0xFFFF, (x >> 32) & 0xFFFF, (x >> 48) & 0xFFFF)

def _join_block_le(left: int, a: int, b: int, c: int) -> bytes:
    x = (left & 0xFFFF) | ((a & 0xFFFF) << 16) | ((b & 0xFFFF) << 32) | ((c & 0xFFFF) << 48)
    return x.to_bytes(8, "little")


def macguffin_key_setup(key16: bytes) -> List[Tuple[int,int,int]]:
    if len(key16) != 16:
        raise ValueError("MacGuffin: ключ должен быть 16 байт.")

    k0 = int.from_bytes(key16[:8], "little")
    k1 = int.from_bytes(key16[8:], "little")

    K: List[Tuple[int,int,int]] = [(0,0,0) for _ in range(ROUNDS)]

    def _round_update(left: int, a: int, b: int, c: int) -> Tuple[int,int,int,int]:
        for i in range(ROUNDS):
            k0w, k1w, k2w = K[i]
            for j in range(1, 9):
                t = _sbox_j(j, _u16(a ^ k0w), _u16(b ^ k1w), _u16(c ^ k2w))
                left = _u16(left ^ t)
                left, a, b, c = a, b, c, left
        return left, a, b, c

    left, a, b, c = (k0 & 0xFFFF, (k0 >> 16) & 0xFFFF, (k0 >> 32) & 0xFFFF, (k0 >> 48) & 0xFFFF)
    for h in range(ROUNDS):
        left, a, b, c = _round_update(left, a, b, c)
        K[h] = (left, a, b)

    left, a, b, c = (k1 & 0xFFFF, (k1 >> 16) & 0xFFFF, (k1 >> 32) & 0xFFFF, (k1 >> 48) & 0xFFFF)
    for h in range(ROUNDS):
        left, a, b, c = _round_update(left, a, b, c)
        k0w, k1w, k2w = K[h]
        K[h] = (_u16(k0w ^ left), _u16(k1w ^ a), _u16(k2w ^ b))

    return K

def macguffin_encrypt_block(block8: bytes, K: List[Tuple[int,int,int]]) -> bytes:
    left, a, b, c = _split_block_le(block8)
    for i in range(ROUNDS):
        k0w, k1w, k2w = K[i]
        for j in range(1, 9):
            t = _sbox_j(j, _u16(a ^ k0w), _u16(b ^ k1w), _u16(c ^ k2w))
            left = _u16(left ^ t)
            left, a, b, c = a, b, c, left
    return _join_block_le(left, a, b, c)

def macguffin_decrypt_block(block8: bytes, K: List[Tuple[int,int,int]]) -> bytes:
    w, x, y, z = _split_block_le(block8)
    c, left, a, b = w, x, y, z
    for i in range(ROUNDS - 1, -1, -1):
        k0w, k1w, k2w = K[i]
        for j in range(1, 9):
            t = _sbox_j(j, _u16(a ^ k0w), _u16(b ^ k1w), _u16(c ^ k2w))
            left = _u16(left ^ t)
            left, a, b, c = c, left, a, b
    return _join_block_le(left, a, b, c)


class Mode(Enum):
    ECB = "ecb"
    CBC = "cbc"
    PCBC = "pcbc"
    CFB = "cfb"
    OFB = "ofb"
    CTR = "ctr"
    RDELTA = "rdelta"

def _need_iv(mode: Mode) -> bool:
    return mode != Mode.ECB

def _need_rd(mode: Mode) -> bool:
    return mode == Mode.RDELTA


def _mode_encrypt(pt: bytes, Ktab, mode: Mode, padding: Padding, iv: Optional[bytes],
                  rd: Optional[bytes], poly: int, workers: int) -> bytes:
    bs = BLOCK_SIZE
    data = pad(pt, bs, padding)
    blocks = _chunks(data, bs)

    if mode == Mode.ECB:
        if workers and len(blocks) > 1:
            with ThreadPoolExecutor(max_workers=workers) as ex:
                out_blocks = list(ex.map(lambda b: macguffin_encrypt_block(b, Ktab), blocks))
        else:
            out_blocks = [macguffin_encrypt_block(b, Ktab) for b in blocks]
        return b"".join(out_blocks)

    if iv is None or len(iv) != bs:
        raise ValueError("Нужен IV 8 байт.")

    if mode == Mode.CBC:
        out, prev = [], iv
        for b in blocks:
            c = macguffin_encrypt_block(_xor_bytes(b, prev), Ktab)
            out.append(c); prev = c
        return b"".join(out)

    if mode == Mode.PCBC:
        out, prev_c, prev_p = [], iv, b"\x00"*bs
        for b in blocks:
            x = _xor_bytes(_xor_bytes(b, prev_c), prev_p)
            c = macguffin_encrypt_block(x, Ktab)
            out.append(c); prev_c, prev_p = c, b
        return b"".join(out)

    if mode == Mode.CFB:
        out, prev = [], iv
        for b in blocks:
            g = macguffin_encrypt_block(prev, Ktab)
            c = _xor_bytes(b, g)
            out.append(c); prev = c
        return b"".join(out)

    if mode == Mode.OFB:
        out, o = [], iv
        for b in blocks:
            o = macguffin_encrypt_block(o, Ktab)
            out.append(_xor_bytes(b, o))
        return b"".join(out)

    if mode == Mode.CTR:
        iv_int = int.from_bytes(iv, "little")
        def one(i_b):
            i, b = i_b
            ctr = ((iv_int + i) & ((1<<64)-1)).to_bytes(8, "little")
            ks = macguffin_encrypt_block(ctr, Ktab)
            return _xor_bytes(b, ks)
        if workers and len(blocks) > 1:
            with ThreadPoolExecutor(max_workers=workers) as ex:
                out_blocks = list(ex.map(one, list(enumerate(blocks))))
        else:
            out_blocks = [one((i,b)) for i,b in enumerate(blocks)]
        return b"".join(out_blocks)

    if mode == Mode.RDELTA:
        if rd is None or len(rd) != bs:
            raise ValueError("Нужен RD 8 байт.")
        def one(i_b):
            i, b = i_b
            ctr = i.to_bytes(8, "little")
            delta = _xor_bytes(iv, gf_mul_block(rd, ctr, poly))
            ks = macguffin_encrypt_block(delta, Ktab)
            return _xor_bytes(b, ks)
        if workers and len(blocks) > 1:
            with ThreadPoolExecutor(max_workers=workers) as ex:
                out_blocks = list(ex.map(one, list(enumerate(blocks))))
        else:
            out_blocks = [one((i,b)) for i,b in enumerate(blocks)]
        return b"".join(out_blocks)

    raise ValueError("unknown mode")


def _mode_decrypt(ct: bytes, Ktab, mode: Mode, padding: Padding, iv: Optional[bytes],
                  rd: Optional[bytes], poly: int, workers: int, orig_len: Optional[int]) -> bytes:
    bs = BLOCK_SIZE
    if len(ct) % bs != 0:
        raise ValueError("Шифротекст должен быть кратен 8 байтам.")
    blocks = _chunks(ct, bs)

    if mode == Mode.ECB:
        if workers and len(blocks) > 1:
            with ThreadPoolExecutor(max_workers=workers) as ex:
                pblocks = list(ex.map(lambda b: macguffin_decrypt_block(b, Ktab), blocks))
        else:
            pblocks = [macguffin_decrypt_block(b, Ktab) for b in blocks]
        return unpad(b"".join(pblocks), bs, padding, orig_len)

    if iv is None or len(iv) != bs:
        raise ValueError("Нужен IV 8 байт.")

    if mode == Mode.CBC:
        out, prev = [], iv
        for c in blocks:
            p = _xor_bytes(macguffin_decrypt_block(c, Ktab), prev)
            out.append(p); prev = c
        return unpad(b"".join(out), bs, padding, orig_len)

    if mode == Mode.PCBC:
        out, prev_c, prev_p = [], iv, b"\x00"*bs
        for c in blocks:
            x = macguffin_decrypt_block(c, Ktab)
            p = _xor_bytes(_xor_bytes(x, prev_c), prev_p)
            out.append(p); prev_c, prev_p = c, p
        return unpad(b"".join(out), bs, padding, orig_len)

    if mode == Mode.CFB:
        out, prev = [], iv
        for c in blocks:
            g = macguffin_encrypt_block(prev, Ktab)
            p = _xor_bytes(c, g)
            out.append(p); prev = c
        return unpad(b"".join(out), bs, padding, orig_len)

    if mode == Mode.OFB:
        out, o = [], iv
        for c in blocks:
            o = macguffin_encrypt_block(o, Ktab)
            out.append(_xor_bytes(c, o))
        return unpad(b"".join(out), bs, padding, orig_len)

    if mode == Mode.CTR:
        iv_int = int.from_bytes(iv, "little")
        def one(i_c):
            i, c = i_c
            ctr = ((iv_int + i) & ((1<<64)-1)).to_bytes(8, "little")
            ks = macguffin_encrypt_block(ctr, Ktab)
            return _xor_bytes(c, ks)
        if workers and len(blocks) > 1:
            with ThreadPoolExecutor(max_workers=workers) as ex:
                pblocks = list(ex.map(one, list(enumerate(blocks))))
        else:
            pblocks = [one((i,c)) for i,c in enumerate(blocks)]
        return unpad(b"".join(pblocks), bs, padding, orig_len)

    if mode == Mode.RDELTA:
        if rd is None or len(rd) != bs:
            raise ValueError("Нужен RD 8 байт.")
        def one(i_c):
            i, c = i_c
            ctr = i.to_bytes(8, "little")
            delta = _xor_bytes(iv, gf_mul_block(rd, ctr, poly))
            ks = macguffin_encrypt_block(delta, Ktab)
            return _xor_bytes(c, ks)
        if workers and len(blocks) > 1:
            with ThreadPoolExecutor(max_workers=workers) as ex:
                pblocks = list(ex.map(one, list(enumerate(blocks))))
        else:
            pblocks = [one((i,c)) for i,c in enumerate(blocks)]
        return unpad(b"".join(pblocks), bs, padding, orig_len)

    raise ValueError("unknown mode")


async def encrypt_file_async(in_path: str, out_path: str, key_str: str, mode: Mode, padding: Padding,
                            iv: Optional[bytes], rd: Optional[bytes], poly: int, workers: int):
    def job():
        pt = open(in_path, "rb").read()
        key16 = _derive_key_16_from_string(key_str)
        Ktab = macguffin_key_setup(key16)
        used_iv = iv if not _need_iv(mode) else (iv or secrets.token_bytes(BLOCK_SIZE))
        used_rd = rd if not _need_rd(mode) else (rd or secrets.token_bytes(BLOCK_SIZE))
        ct = _mode_encrypt(pt, Ktab, mode, padding, used_iv, used_rd, poly, workers)
        open(out_path, "wb").write(ct)
        return used_iv, used_rd
    return await asyncio.to_thread(job)

async def decrypt_file_async(in_path: str, out_path: str, key_str: str, mode: Mode, padding: Padding,
                            iv: Optional[bytes], rd: Optional[bytes], poly: int, workers: int, orig_len: Optional[int]):
    def job():
        ct = open(in_path, "rb").read()
        key16 = _derive_key_16_from_string(key_str)
        Ktab = macguffin_key_setup(key16)
        pt = _mode_decrypt(ct, Ktab, mode, padding, iv, rd, poly, workers, orig_len)
        open(out_path, "wb").write(pt)
    return await asyncio.to_thread(job)


def _prompt(msg: str) -> str:
    return input(msg).strip()

def _choose(title: str, options):
    print(title)
    for i, (_, lbl) in enumerate(options, 1):
        print(f" {i}) {lbl}")
    while True:
        s = _prompt("Выбор: ").lower()
        if s.isdigit():
            idx = int(s)
            if 1 <= idx <= len(options):
                return options[idx-1][0]
        for k, _ in options:
            if s == k:
                return k
        print("Неверный ввод.")

def _read_iv(msg: str) -> Optional[bytes]:
    s = _prompt(msg)
    if s == "":
        return None
    return _parse_hex_bytes(s, BLOCK_SIZE)

def _read_poly(msg: str) -> int:
    s = _prompt(msg).lower().replace(" ", "")
    if s == "":
        return 0x11B
    if s.startswith("0x"):
        s = s[2:]
    return int(s, 16)


def main():
    act = _choose("Действие:", [("enc","Зашифровать"),("dec","Расшифровать")])
    mode_s = _choose("Режим:", [("ecb","ECB"),("cbc","CBC"),("pcbc","PCBC"),("cfb","CFB"),
                               ("ofb","OFB"),("ctr","CTR"),("rdelta","RandomDelta")])
    pad_s = _choose("Набивка:", [("none","None"),("zeros","Zeros"),("x923","ANSI X9.23"),
                                ("pkcs7","PKCS7"),("iso10126","ISO 10126")])

    in_path = _prompt("Входной файл: ")
    out_path = _prompt("Выходной файл: ")
    key_str = _prompt("Ключ (строка): ")
    if not key_str:
        raise SystemExit("Пустой ключ.")

    mode = Mode(mode_s)
    padding = Padding(pad_s)

    iv = None
    rd = None
    if _need_iv(mode):
        iv = _read_iv("IV HEX (16 символов), Enter = сгенерировать: ")
    if _need_rd(mode):
        rd = _read_iv("RD HEX (16 символов), Enter = сгенерировать: ")

    poly = 0x11B
    if mode == Mode.RDELTA:
        poly = _read_poly("Полином GF(2^8) (например 11B), Enter = 11B: ")

    workers = 0
    if mode in (Mode.ECB, Mode.CTR, Mode.RDELTA):
        s = _prompt("Потоки (0 = выкл): ")
        if s.isdigit():
            workers = int(s)

    if act == "enc":
        used_iv, used_rd = asyncio.run(encrypt_file_async(in_path, out_path, key_str, mode, padding, iv, rd, poly, workers))
        if used_iv is not None:
            print("IV =", used_iv.hex())
        if used_rd is not None:
            print("RD =", used_rd.hex())
        if mode == Mode.RDELTA:
            print("POLY =", hex(poly))
        print("OK")
    else:
        orig_len = None
        if padding == Padding.ZEROS:
            s = _prompt("OrigLen (для Zeros, Enter = пропустить): ")
            if s.isdigit():
                orig_len = int(s)
        asyncio.run(decrypt_file_async(in_path, out_path, key_str, mode, padding, iv, rd, poly, workers, orig_len))
        print("OK")


if __name__ == "__main__":
    main()
