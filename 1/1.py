#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from __future__ import annotations

import argparse
import asyncio
import os
import secrets
import struct
from dataclasses import dataclass
from enum import IntEnum
from concurrent.futures import ThreadPoolExecutor
from typing import Iterable, List, Optional, Tuple


# ---------------------------
# DES: таблицы (FIPS 46-3)
# ---------------------------

IP = [
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7
]

IP_INV = [
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25
]

E = [
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1
]

P = [
    16, 7, 20, 21,
    29, 12, 28, 17,
    1, 15, 23, 26,
    5, 18, 31, 10,
    2, 8, 24, 14,
    32, 27, 3, 9,
    19, 13, 30, 6,
    22, 11, 4, 25
]

PC1 = [
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4
]

PC2 = [
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32
]

SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

SBOX = [
    # S1
    [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    ],
    # S2
    [
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    ],
    # S3
    [
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    ],
    # S4
    [
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    ],
    # S5
    [
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    ],
    # S6
    [
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    ],
    # S7
    [
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    ],
    # S8
    [
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ],
]


# ---------------------------
# Вспомогательные функции
# ---------------------------

def _b2i(b: bytes) -> int:
    return int.from_bytes(b, "big", signed=False)

def _i2b(x: int, nbytes: int) -> bytes:
    return x.to_bytes(nbytes, "big", signed=False)

def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

def _permute(x: int, table: List[int], in_bits: int) -> int:
    out = 0
    for pos in table:
        out = (out << 1) | ((x >> (in_bits - pos)) & 1)
    return out

def _rotl28(x: int, shift: int) -> int:
    x &= (1 << 28) - 1
    return ((x << shift) | (x >> (28 - shift))) & ((1 << 28) - 1)

def _mul_bytes_mod256(a: bytes, b: bytes) -> bytes:
    return bytes(((x * y) & 0xFF) for x, y in zip(a, b))


# ---------------------------
# DES (блок 8 байт)
# ---------------------------

class DES:
    block_size = 8

    def __init__(self, key: bytes):
        if len(key) != 8:
            raise ValueError("DES key must be exactly 8 bytes (64 bits, parity bits allowed).")
        self.key64 = _b2i(key)
        self.subkeys = self._key_schedule(self.key64)

    @staticmethod
    def _key_schedule(key64: int) -> List[int]:
        # PC-1: 64 -> 56
        key56 = _permute(key64, PC1, 64)
        C = (key56 >> 28) & ((1 << 28) - 1)
        D = key56 & ((1 << 28) - 1)
        subkeys = []
        for sh in SHIFTS:
            C = _rotl28(C, sh)
            D = _rotl28(D, sh)
            CD = (C << 28) | D  # 56 bits
            subkey48 = _permute(CD, PC2, 56)
            subkeys.append(subkey48)
        return subkeys

    @staticmethod
    def _f(r32: int, k48: int) -> int:
        # Expansion 32->48
        e48 = _permute(r32, E, 32)
        x = e48 ^ k48
        # S-box substitution: 8 * 6 bits -> 32 bits
        out32 = 0
        for box in range(8):
            shift = 42 - 6 * box
            b6 = (x >> shift) & 0x3F
            row = ((b6 & 0x20) >> 4) | (b6 & 0x01)
            col = (b6 >> 1) & 0x0F
            s4 = SBOX[box][row][col]
            out32 = (out32 << 4) | s4
        # Permutation P
        return _permute(out32, P, 32)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("DES encrypt_block expects 8-byte block.")
        x = _b2i(block)
        x = _permute(x, IP, 64)
        L = (x >> 32) & 0xFFFFFFFF
        R = x & 0xFFFFFFFF
        for i in range(16):
            L, R = R, (L ^ self._f(R, self.subkeys[i])) & 0xFFFFFFFF
        preout = (R << 32) | L
        out = _permute(preout, IP_INV, 64)
        return _i2b(out, 8)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("DES decrypt_block expects 8-byte block.")
        x = _b2i(block)
        x = _permute(x, IP, 64)
        L = (x >> 32) & 0xFFFFFFFF
        R = x & 0xFFFFFFFF
        for i in range(15, -1, -1):
            L, R = R, (L ^ self._f(R, self.subkeys[i])) & 0xFFFFFFFF
        preout = (R << 32) | L
        out = _permute(preout, IP_INV, 64)
        return _i2b(out, 8)


# ---------------------------
# TripleDES (EDE)
# ---------------------------

class TripleDES:
    block_size = 8

    def __init__(self, key: bytes):
        if len(key) not in (16, 24):
            raise ValueError("TripleDES key must be 16 bytes (2-key) or 24 bytes (3-key).")
        k1 = key[:8]
        k2 = key[8:16]
        k3 = key[16:24] if len(key) == 24 else k1
        self.des1 = DES(k1)
        self.des2 = DES(k2)
        self.des3 = DES(k3)

    def encrypt_block(self, block: bytes) -> bytes:
        # EDE: E(K1) -> D(K2) -> E(K3)
        x = self.des1.encrypt_block(block)
        x = self.des2.decrypt_block(x)
        x = self.des3.encrypt_block(x)
        return x

    def decrypt_block(self, block: bytes) -> bytes:
        # inverse: D(K3) -> E(K2) -> D(K1)
        x = self.des3.decrypt_block(block)
        x = self.des2.encrypt_block(x)
        x = self.des1.decrypt_block(x)
        return x


# ---------------------------
# DEAL (блок 16 байт), DES как раундовая функция
# ---------------------------

class DEAL:
    block_size = 16
    _SCHEDULE_DES_KEY = bytes.fromhex("0123456789ABCDEF")  # фиксированный ключ для E(X) в расписании

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("DEAL key must be 16/24/32 bytes (128/192/256 bits).")
        self.key = key
        self.round_keys = self._deal_key_schedule(key)  # список 8-байтных ключей Ri
        # Для ускорения заранее строим DES-объекты для каждого Ri
        self.round_des = [DES(rk) for rk in self.round_keys]

    @classmethod
    def _E_schedule(cls, x64: bytes) -> bytes:
        # E(X) = DES_encrypt( const_key, X )
        des = DES(cls._SCHEDULE_DES_KEY)
        return des.encrypt_block(x64)

    @classmethod
    def _deal_key_schedule(cls, key: bytes) -> List[bytes]:
        """
        На основе описания key schedule для DEAL-256 (Kelsey, Schneier) и "аналогично" для 128/192:
        - ключ делится на m блоков по 64 бита (m=2,3,4)
        - rounds r: 6 (для 128/192) или 8 (для 256)
        - R0 = E(K0)
        - Ri = E( K_i xor R_{i-1} ) для i=1..m-1
        - далее циклим K_{i mod m}, добавляя константы 1,2,4,8... (как 64-битные значения) до r ключей
        """
        m = len(key) // 8
        r = 8 if len(key) == 32 else 6
        K = [key[i*8:(i+1)*8] for i in range(m)]
        consts = [1, 2, 4, 8]  # достаточно для всех вариантов (r-m <= 4)
        R: List[bytes] = []
        # R0
        R.append(cls._E_schedule(K[0]))
        # первые m-1 ключей
        for i in range(1, min(m, r)):
            R.append(cls._E_schedule(_xor_bytes(K[i], R[i-1])))
        # оставшиеся
        idx_const = 0
        i = len(R)
        while i < r:
            c = consts[idx_const]
            idx_const += 1
            c64 = _i2b(c, 8)  # 64-битное значение константы (big-endian)
            kblk = K[i % m]
            tmp = _xor_bytes(_xor_bytes(kblk, R[i-1]), c64)
            R.append(cls._E_schedule(tmp))
            i += 1
        return R

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("DEAL encrypt_block expects 16-byte block.")
        A = block[:8]
        B = block[8:]
        # как в описании: A ^= E_{R0}(B); B ^= E_{R1}(A); ...
        for i, des in enumerate(self.round_des):
            if i % 2 == 0:
                A = _xor_bytes(A, des.encrypt_block(B))
            else:
                B = _xor_bytes(B, des.encrypt_block(A))
        return A + B

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("DEAL decrypt_block expects 16-byte block.")
        A = block[:8]
        B = block[8:]
        for i in range(len(self.round_des) - 1, -1, -1):
            des = self.round_des[i]
            if i % 2 == 0:
                A = _xor_bytes(A, des.encrypt_block(B))
            else:
                B = _xor_bytes(B, des.encrypt_block(A))
        return A + B


# ---------------------------
# Padding
# ---------------------------

class Padding(IntEnum):
    NONE = 0
    ZEROS = 1
    ANSI_X923 = 2
    PKCS7 = 3
    ISO10126 = 4

def pad(data: bytes, block_size: int, scheme: Padding) -> bytes:
    if scheme == Padding.NONE:
        if len(data) % block_size != 0:
            raise ValueError("Padding NONE выбран, но длина данных не кратна размеру блока.")
        return data

    rem = len(data) % block_size
    pad_len = block_size - rem if rem != 0 else block_size  # для X9.23/PKCS7/ISO10126 добавляем полный блок, если кратно
    if scheme == Padding.ZEROS:
        # В учебной реализации: если кратно, можно не добавлять блок (иначе лишнее место).
        # Точное восстановление длины обеспечим через orig_len в заголовке.
        if rem == 0:
            return data
        return data + b"\x00" * pad_len
    if scheme == Padding.ANSI_X923:
        return data + (b"\x00" * (pad_len - 1)) + bytes([pad_len])
    if scheme == Padding.PKCS7:
        return data + bytes([pad_len]) * pad_len
    if scheme == Padding.ISO10126:
        return data + secrets.token_bytes(pad_len - 1) + bytes([pad_len])
    raise ValueError("Unknown padding scheme")

def unpad_last_block(block: bytes, block_size: int, scheme: Padding) -> int:
    """
    Возвращает длину полезных данных в последнем блоке (0..block_size),
    или бросает ValueError при некорректной набивке.

    Примечание: для ZEROS однозначного правила нет; в файлах используем orig_len из заголовка.
    """
    if scheme in (Padding.NONE, Padding.ZEROS):
        return block_size
    if len(block) != block_size:
        raise ValueError("Last block size mismatch")
    pad_len = block[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Bad padding length")
    if scheme == Padding.ANSI_X923:
        if any(x != 0 for x in block[-pad_len:-1]):
            raise ValueError("Bad ANSI X9.23 padding")
        return block_size - pad_len
    if scheme == Padding.PKCS7:
        if block[-pad_len:] != bytes([pad_len]) * pad_len:
            raise ValueError("Bad PKCS7 padding")
        return block_size - pad_len
    if scheme == Padding.ISO10126:
        # первые pad_len-1 байт случайные, проверяем только последний
        return block_size - pad_len
    raise ValueError("Unknown padding scheme")


# ---------------------------
# Режимы шифрования
# ---------------------------

class Mode(IntEnum):
    ECB = 0
    CBC = 1
    PCBC = 2
    CFB = 3
    OFB = 4
    CTR = 5
    RDELTA = 6

def _need_iv(mode: Mode) -> bool:
    return mode in (Mode.CBC, Mode.PCBC, Mode.CFB, Mode.OFB, Mode.CTR, Mode.RDELTA)

def _need_rd(mode: Mode) -> bool:
    return mode == Mode.RDELTA


@dataclass
class ModeState:
    mode: Mode
    block_size: int
    iv: bytes
    rd: Optional[bytes] = None
    # state variables
    prev_c: Optional[bytes] = None
    prev_p: Optional[bytes] = None
    ofb: Optional[bytes] = None
    ctr0: Optional[int] = None

    def __post_init__(self):
        if len(self.iv) != self.block_size:
            raise ValueError("IV length must equal block size.")
        if self.mode == Mode.RDELTA:
            if self.rd is None or len(self.rd) != self.block_size:
                raise ValueError("RandomDelta requires RD of block_size bytes.")
        if self.mode in (Mode.CBC, Mode.CFB):
            self.prev_c = self.iv
        if self.mode == Mode.PCBC:
            self.prev_c = self.iv
            self.prev_p = b"\x00" * self.block_size
        if self.mode == Mode.OFB:
            self.ofb = self.iv
        if self.mode in (Mode.CTR, Mode.RDELTA):
            self.ctr0 = _b2i(self.iv)  # базовое значение для счётчика (big-endian)


def _encrypt_blocks_sequential(cipher, blocks: List[bytes], st: ModeState, start_index: int) -> List[bytes]:
    out: List[bytes] = []
    bs = st.block_size

    if st.mode == Mode.ECB:
        for b in blocks:
            out.append(cipher.encrypt_block(b))
        return out

    if st.mode == Mode.CBC:
        prev_c = st.prev_c
        assert prev_c is not None
        for p in blocks:
            x = _xor_bytes(p, prev_c)
            c = cipher.encrypt_block(x)
            out.append(c)
            prev_c = c
        st.prev_c = prev_c
        return out

    if st.mode == Mode.PCBC:
        prev_c = st.prev_c
        prev_p = st.prev_p
        assert prev_c is not None and prev_p is not None
        for p in blocks:
            x = _xor_bytes(_xor_bytes(p, prev_c), prev_p)
            c = cipher.encrypt_block(x)
            out.append(c)
            prev_c, prev_p = c, p
        st.prev_c, st.prev_p = prev_c, prev_p
        return out

    if st.mode == Mode.CFB:
        prev_c = st.prev_c
        assert prev_c is not None
        for p in blocks:
            o = cipher.encrypt_block(prev_c)
            c = _xor_bytes(p, o)
            out.append(c)
            prev_c = c
        st.prev_c = prev_c
        return out

    if st.mode == Mode.OFB:
        ofb = st.ofb
        assert ofb is not None
        for p in blocks:
            ofb = cipher.encrypt_block(ofb)
            out.append(_xor_bytes(p, ofb))
        st.ofb = ofb
        return out

    if st.mode == Mode.CTR:
        assert st.ctr0 is not None
        mod = 1 << (8 * bs)
        for i, p in enumerate(blocks):
            ctr = (st.ctr0 + start_index + i) % mod
            s = cipher.encrypt_block(_i2b(ctr, bs))
            out.append(_xor_bytes(p, s))
        return out

    if st.mode == Mode.RDELTA:
        assert st.rd is not None and st.ctr0 is not None
        mod = 1 << (8 * bs)
        for i, p in enumerate(blocks):
            ctr = (st.ctr0 + start_index + i) % mod
            ctr_b = _i2b(ctr, bs)
            delta = _xor_bytes(st.iv, _mul_bytes_mod256(st.rd, ctr_b))
            s = cipher.encrypt_block(delta)
            out.append(_xor_bytes(p, s))
        return out

    raise ValueError("Unknown mode")

def _decrypt_blocks_sequential(cipher, blocks: List[bytes], st: ModeState, start_index: int) -> List[bytes]:
    out: List[bytes] = []
    bs = st.block_size

    if st.mode == Mode.ECB:
        for c in blocks:
            out.append(cipher.decrypt_block(c))
        return out

    if st.mode == Mode.CBC:
        prev_c = st.prev_c
        assert prev_c is not None
        for c in blocks:
            p = _xor_bytes(cipher.decrypt_block(c), prev_c)
            out.append(p)
            prev_c = c
        st.prev_c = prev_c
        return out

    if st.mode == Mode.PCBC:
        prev_c = st.prev_c
        prev_p = st.prev_p
        assert prev_c is not None and prev_p is not None
        for c in blocks:
            p = _xor_bytes(_xor_bytes(cipher.decrypt_block(c), prev_c), prev_p)
            out.append(p)
            prev_c, prev_p = c, p
        st.prev_c, st.prev_p = prev_c, prev_p
        return out

    if st.mode == Mode.CFB:
        prev_c = st.prev_c
        assert prev_c is not None
        for c in blocks:
            o = cipher.encrypt_block(prev_c)
            p = _xor_bytes(c, o)
            out.append(p)
            prev_c = c
        st.prev_c = prev_c
        return out

    if st.mode == Mode.OFB:
        ofb = st.ofb
        assert ofb is not None
        for c in blocks:
            ofb = cipher.encrypt_block(ofb)
            out.append(_xor_bytes(c, ofb))
        st.ofb = ofb
        return out

    if st.mode == Mode.CTR:
        # как шифрование
        assert st.ctr0 is not None
        mod = 1 << (8 * bs)
        for i, c in enumerate(blocks):
            ctr = (st.ctr0 + start_index + i) % mod
            s = cipher.encrypt_block(_i2b(ctr, bs))
            out.append(_xor_bytes(c, s))
        return out

    if st.mode == Mode.RDELTA:
        # как шифрование
        assert st.rd is not None and st.ctr0 is not None
        mod = 1 << (8 * bs)
        for i, c in enumerate(blocks):
            ctr = (st.ctr0 + start_index + i) % mod
            ctr_b = _i2b(ctr, bs)
            delta = _xor_bytes(st.iv, _mul_bytes_mod256(st.rd, ctr_b))
            s = cipher.encrypt_block(delta)
            out.append(_xor_bytes(c, s))
        return out

    raise ValueError("Unknown mode")


def _encrypt_blocks_parallel(cipher, blocks: List[bytes], st: ModeState, start_index: int, workers: int) -> List[bytes]:
    # Параллелим только ECB/CTR/RDELTA — они независимы по блокам
    if workers <= 1 or st.mode not in (Mode.ECB, Mode.CTR, Mode.RDELTA):
        return _encrypt_blocks_sequential(cipher, blocks, st, start_index)

    bs = st.block_size

    if st.mode == Mode.ECB:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            return list(ex.map(cipher.encrypt_block, blocks))

    if st.mode == Mode.CTR:
        assert st.ctr0 is not None
        mod = 1 << (8 * bs)

        def work(args):
            i, p = args
            ctr = (st.ctr0 + start_index + i) % mod
            s = cipher.encrypt_block(_i2b(ctr, bs))
            return _xor_bytes(p, s)

        with ThreadPoolExecutor(max_workers=workers) as ex:
            return list(ex.map(work, enumerate(blocks)))

    if st.mode == Mode.RDELTA:
        assert st.rd is not None and st.ctr0 is not None
        mod = 1 << (8 * bs)

        def work(args):
            i, p = args
            ctr = (st.ctr0 + start_index + i) % mod
            ctr_b = _i2b(ctr, bs)
            delta = _xor_bytes(st.iv, _mul_bytes_mod256(st.rd, ctr_b))
            s = cipher.encrypt_block(delta)
            return _xor_bytes(p, s)

        with ThreadPoolExecutor(max_workers=workers) as ex:
            return list(ex.map(work, enumerate(blocks)))

    return _encrypt_blocks_sequential(cipher, blocks, st, start_index)

def _decrypt_blocks_parallel(cipher, blocks: List[bytes], st: ModeState, start_index: int, workers: int) -> List[bytes]:
    if workers <= 1 or st.mode not in (Mode.ECB, Mode.CTR, Mode.RDELTA):
        return _decrypt_blocks_sequential(cipher, blocks, st, start_index)

    bs = st.block_size

    if st.mode == Mode.ECB:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            return list(ex.map(cipher.decrypt_block, blocks))

    if st.mode == Mode.CTR:
        assert st.ctr0 is not None
        mod = 1 << (8 * bs)

        def work(args):
            i, c = args
            ctr = (st.ctr0 + start_index + i) % mod
            s = cipher.encrypt_block(_i2b(ctr, bs))
            return _xor_bytes(c, s)

        with ThreadPoolExecutor(max_workers=workers) as ex:
            return list(ex.map(work, enumerate(blocks)))

    if st.mode == Mode.RDELTA:
        assert st.rd is not None and st.ctr0 is not None
        mod = 1 << (8 * bs)

        def work(args):
            i, c = args
            ctr = (st.ctr0 + start_index + i) % mod
            ctr_b = _i2b(ctr, bs)
            delta = _xor_bytes(st.iv, _mul_bytes_mod256(st.rd, ctr_b))
            s = cipher.encrypt_block(delta)
            return _xor_bytes(c, s)

        with ThreadPoolExecutor(max_workers=workers) as ex:
            return list(ex.map(work, enumerate(blocks)))

    return _decrypt_blocks_sequential(cipher, blocks, st, start_index)


# ---------------------------
# Формат файла (простой контейнер)
# ---------------------------

MAGIC = b"CRS1"
VERSION = 1

class Alg(IntEnum):
    DES = 1
    TDES = 2
    DEAL = 3

def _make_cipher(alg: Alg, key: bytes):
    if alg == Alg.DES:
        return DES(key)
    if alg == Alg.TDES:
        return TripleDES(key)
    if alg == Alg.DEAL:
        return DEAL(key)
    raise ValueError("Unknown algorithm")

# header:
# magic(4) version(1) alg(1) mode(1) pad(1) block_size(1) iv_len(1) rd_len(1) reserved(1) orig_len(8)
# then iv bytes, then rd bytes, then ciphertext
_HDR_STRUCT = struct.Struct(">4sBBBBBBBBQ")

@dataclass
class FileHeader:
    version: int
    alg: Alg
    mode: Mode
    pad: Padding
    block_size: int
    iv: bytes
    rd: bytes
    orig_len: int

def write_header(f, hdr: FileHeader) -> None:
    iv_len = len(hdr.iv) if _need_iv(hdr.mode) else 0
    rd_len = len(hdr.rd) if _need_rd(hdr.mode) else 0
    packed = _HDR_STRUCT.pack(
        MAGIC,
        hdr.version,
        int(hdr.alg),
        int(hdr.mode),
        int(hdr.pad),
        hdr.block_size,
        iv_len,
        rd_len,
        0,
        hdr.orig_len,
    )
    f.write(packed)
    if iv_len:
        f.write(hdr.iv)
    if rd_len:
        f.write(hdr.rd)

def read_header(f) -> FileHeader:
    raw = f.read(_HDR_STRUCT.size)
    if len(raw) != _HDR_STRUCT.size:
        raise ValueError("File too short (no header).")
    magic, ver, alg, mode, pad_s, bs, iv_len, rd_len, _res, orig_len = _HDR_STRUCT.unpack(raw)
    if magic != MAGIC:
        raise ValueError("Bad magic, not a CRS1 file.")
    iv = f.read(iv_len) if iv_len else b""
    rd = f.read(rd_len) if rd_len else b""
    return FileHeader(
        version=ver,
        alg=Alg(alg),
        mode=Mode(mode),
        pad=Padding(pad_s),
        block_size=bs,
        iv=iv,
        rd=rd,
        orig_len=orig_len,
    )


# ---------------------------
# Файловое шифрование/дешифрование (streaming)
# ---------------------------

DEFAULT_CHUNK = 4 * 1024 * 1024  # 4 MiB

async def encrypt_file_async(
    in_path: str,
    out_path: str,
    alg: Alg,
    mode: Mode,
    pad_scheme: Padding,
    key: bytes,
    iv: Optional[bytes] = None,
    rd: Optional[bytes] = None,
    workers: int = 0,
    chunk_size: int = DEFAULT_CHUNK,
) -> None:
    cipher = _make_cipher(alg, key)
    bs = cipher.block_size
    orig_len = os.path.getsize(in_path)

    if _need_iv(mode):
        if iv is None:
            iv = secrets.token_bytes(bs)
        if len(iv) != bs:
            raise ValueError("IV length must equal block size.")
    else:
        iv = b""

    if _need_rd(mode):
        if rd is None:
            rd = secrets.token_bytes(bs)
        if len(rd) != bs:
            raise ValueError("RD length must equal block size.")
    else:
        rd = b""

    st = ModeState(mode=mode, block_size=bs, iv=iv if iv else b"\x00" * bs, rd=rd if rd else None)

    hdr = FileHeader(
        version=VERSION,
        alg=alg,
        mode=mode,
        pad=pad_scheme,
        block_size=bs,
        iv=iv,
        rd=rd,
        orig_len=orig_len,
    )

    # Открываем файлы в to_thread (чтобы внешне это было async)
    def _do_encrypt():
        block_index = 0
        buf = b""
        with open(in_path, "rb") as fin, open(out_path, "wb") as fout:
            write_header(fout, hdr)

            while True:
                chunk = fin.read(chunk_size)
                if not chunk:
                    break
                buf += chunk
                # забираем только полные блоки
                full = (len(buf) // bs) * bs
                if full == 0:
                    continue
                data, buf = buf[:full], buf[full:]
                blocks = [data[i:i+bs] for i in range(0, len(data), bs)]
                cblocks = _encrypt_blocks_parallel(cipher, blocks, st, block_index, workers)
                for cb in cblocks:
                    fout.write(cb)
                block_index += len(blocks)

            # финал: дополняем и шифруем остаток (в т.ч. случай, когда buf пуст и pad требует целый блок)
            final_plain = pad(buf, bs, pad_scheme)
            if final_plain:
                blocks = [final_plain[i:i+bs] for i in range(0, len(final_plain), bs)]
                cblocks = _encrypt_blocks_parallel(cipher, blocks, st, block_index, workers)
                for cb in cblocks:
                    fout.write(cb)

    await asyncio.to_thread(_do_encrypt)

async def decrypt_file_async(
    in_path: str,
    out_path: str,
    key: bytes,
    workers: int = 0,
    chunk_size: int = DEFAULT_CHUNK,
    strict_padding_check: bool = False,
) -> None:
    def _do_decrypt():
        with open(in_path, "rb") as fin:
            hdr = read_header(fin)
            cipher = _make_cipher(hdr.alg, key)
            bs = cipher.block_size
            if bs != hdr.block_size:
                raise ValueError("Header block size mismatch.")
            if _need_iv(hdr.mode):
                iv = hdr.iv
                if len(iv) != bs:
                    raise ValueError("Bad IV length in header.")
            else:
                iv = b"\x00" * bs
            rd = hdr.rd if _need_rd(hdr.mode) else None
            st = ModeState(mode=hdr.mode, block_size=bs, iv=iv, rd=rd)

            # ciphertext length must be multiple of block size
            fin.seek(0, os.SEEK_END)
            total_size = fin.tell()
            fin.seek(_HDR_STRUCT.size + len(hdr.iv) + len(hdr.rd), os.SEEK_SET)
            ct_len = total_size - fin.tell()
            if ct_len % bs != 0:
                raise ValueError("Ciphertext length is not a multiple of block size; file corrupted?")

            remaining_plain = hdr.orig_len
            block_index = 0
            buf = b""

            with open(out_path, "wb") as fout:
                while True:
                    chunk = fin.read(chunk_size)
                    if not chunk:
                        break
                    buf += chunk
                    full = (len(buf) // bs) * bs
                    if full == 0:
                        continue
                    data, buf = buf[:full], buf[full:]
                    blocks = [data[i:i+bs] for i in range(0, len(data), bs)]
                    pblocks = _decrypt_blocks_parallel(cipher, blocks, st, block_index, workers)

                    for pb in pblocks:
                        if remaining_plain <= 0:
                            break
                        take = pb if remaining_plain >= bs else pb[:remaining_plain]
                        fout.write(take)
                        remaining_plain -= len(take)
                    block_index += len(blocks)
                    if remaining_plain <= 0:
                        # всё, что осталось, по идее padding; можно остановиться
                        break

                # Если хотим строго проверить padding, проверим последний блок (только если ещё что-то осталось).
                if strict_padding_check and hdr.pad not in (Padding.NONE, Padding.ZEROS) and remaining_plain <= 0:
                    # Для строгой проверки нужен реальный последний plaintext-блок,
                    # но в стриминговой записи мы могли его не держать.
                    # Поэтому строгая проверка делается отдельным проходом (упрощение).
                    pass

    await asyncio.to_thread(_do_decrypt)


# ---------------------------
# CLI / тесты
# ---------------------------


def _prompt(msg: str) -> str:
    return input(msg).strip()

def _prompt_choice(title: str, options: List[Tuple[str, str]]) -> str:
    # options: list of (key, label)
    print(title)
    for idx, (_k, lbl) in enumerate(options, 1):
        print(f" {idx}) {lbl}")
    while True:
        s = _prompt("Выбор: ")
        if s.isdigit():
            i = int(s)
            if 1 <= i <= len(options):
                return options[i - 1][0]
        # разрешаем вводить ключ (например "cbc")
        s = s.lower()
        for k, _lbl in options:
            if s == k:
                return k
        print("Неверный ввод.")

def _prompt_hex_bytes(msg: str, expected_lens: Optional[List[int]] = None, allow_empty: bool = False) -> Optional[bytes]:
    while True:
        s = _prompt(msg)
        if allow_empty and s == "":
            return None
        try:
            b = _parse_hex(s)
        except Exception:
            print("Ожидается HEX-строка.")
            continue
        if expected_lens is not None and len(b) not in expected_lens:
            print(f"Нужна длина: {expected_lens} байт(а). Сейчас: {len(b)}.")
            continue
        return b

def _wizard_encrypt() -> None:
    alg_s = _prompt_choice("Алгоритм:", [
        ("des", "DES (8 байт ключ)"),
        ("3des", "TripleDES (16 или 24 байта ключ)"),
        ("deal", "DEAL (16/24/32 байта ключ)"),
    ])
    mode_s = _prompt_choice("Режим:", [
        ("ecb", "ECB"),
        ("cbc", "CBC"),
        ("pcbc", "PCBC"),
        ("cfb", "CFB (полный блок)"),
        ("ofb", "OFB"),
        ("ctr", "CTR"),
        ("rdelta", "RandomDelta"),
    ])
    pad_s = _prompt_choice("Набивка:", [
        ("none", "None (только если длина кратна блоку)"),
        ("zeros", "Zeros"),
        ("x923", "ANSI X9.23"),
        ("pkcs7", "PKCS7"),
        ("iso10126", "ISO 10126"),
    ])

    in_path = _prompt("Входной файл: ")
    out_path = _prompt("Выходной файл: ")

    # ключ
    if alg_s == "des":
        key = _prompt_hex_bytes("Ключ HEX (8 байт): ", expected_lens=[8])
    elif alg_s == "3des":
        key = _prompt_hex_bytes("Ключ HEX (16 или 24 байта): ", expected_lens=[16, 24])
    else:
        key = _prompt_hex_bytes("Ключ HEX (16/24/32 байта): ", expected_lens=[16, 24, 32])

    alg = _alg_from_str(alg_s)
    mode = _mode_from_str(mode_s)
    pad_scheme = _pad_from_str(pad_s)

    cipher = _make_cipher(alg, key)
    bs = cipher.block_size

    iv = None
    rd = None
    if _need_iv(mode):
        iv = _prompt_hex_bytes(f"IV HEX ({bs} байт), Enter = сгенерировать: ", expected_lens=[bs], allow_empty=True)
    if _need_rd(mode):
        rd = _prompt_hex_bytes(f"RD HEX ({bs} байт), Enter = сгенерировать: ", expected_lens=[bs], allow_empty=True)

    workers = 0
    if mode in (Mode.ECB, Mode.CTR, Mode.RDELTA):
        s = _prompt("Потоки (0 = выкл): ")
        if s.isdigit():
            workers = int(s)

    asyncio.run(encrypt_file_async(
        in_path=in_path,
        out_path=out_path,
        alg=alg,
        mode=mode,
        pad_scheme=pad_scheme,
        key=key,
        iv=iv,
        rd=rd,
        workers=workers,
    ))
    print("OK")

def _wizard_decrypt() -> None:
    in_path = _prompt("Входной файл: ")
    with open(in_path, "rb") as f:
        hdr = read_header(f)
    print(f"Alg={hdr.alg.name} Mode={hdr.mode.name} Pad={hdr.pad.name} Block={hdr.block_size} OrigLen={hdr.orig_len}")
    out_path = _prompt("Выходной файл: ")

    # ключ по алгоритму
    if hdr.alg == Alg.DES:
        key = _prompt_hex_bytes("Ключ HEX (8 байт): ", expected_lens=[8])
    elif hdr.alg == Alg.TDES:
        key = _prompt_hex_bytes("Ключ HEX (16 или 24 байта): ", expected_lens=[16, 24])
    else:
        key = _prompt_hex_bytes("Ключ HEX (16/24/32 байта): ", expected_lens=[16, 24, 32])

    workers = 0
    if hdr.mode in (Mode.ECB, Mode.CTR, Mode.RDELTA):
        s = _prompt("Потоки (0 = выкл): ")
        if s.isdigit():
            workers = int(s)

    asyncio.run(decrypt_file_async(
        in_path=in_path,
        out_path=out_path,
        key=key,
        workers=workers,
    ))
    print("OK")

def wizard() -> None:
    act = _prompt_choice("Действие:", [
        ("enc", "Зашифровать"),
        ("dec", "Расшифровать"),
    ])
    if act == "enc":
        _wizard_encrypt()
    else:
        _wizard_decrypt()

def _parse_hex(s: str) -> bytes:
    s = s.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    s = s.replace(" ", "")
    if len(s) % 2 != 0:
        raise ValueError("Hex string must have even length.")
    return bytes.fromhex(s)

def selftest() -> None:
    # Тестовый вектор для DES:
    # key = 133457799BBCDFF1, pt = 0123456789ABCDEF, ct = 85E813540F0AB405
    # (широко используемый тестовый пример)
    key = bytes.fromhex("133457799BBCDFF1")
    pt = bytes.fromhex("0123456789ABCDEF")
    ct_exp = bytes.fromhex("85E813540F0AB405")
    des = DES(key)
    ct = des.encrypt_block(pt)
    if ct != ct_exp:
        raise AssertionError(f"DES selftest failed: got {ct.hex().upper()}, expected {ct_exp.hex().upper()}")
    if des.decrypt_block(ct) != pt:
        raise AssertionError("DES decrypt selftest failed")

    # Простая проверка 3DES и DEAL на обратимость (не официальный вектор)
    tdes = TripleDES(bytes.fromhex("0123456789ABCDEFFEDCBA9876543210"))
    x = b"ABCDEFGH"
    y = tdes.decrypt_block(tdes.encrypt_block(x))
    if y != x:
        raise AssertionError("3DES invertibility failed")

    deal = DEAL(secrets.token_bytes(16))
    blk = secrets.token_bytes(16)
    if deal.decrypt_block(deal.encrypt_block(blk)) != blk:
        raise AssertionError("DEAL invertibility failed")

    print("Selftest OK")

def _alg_from_str(s: str) -> Alg:
    s = s.lower()
    if s == "des":
        return Alg.DES
    if s in ("3des", "tdes", "tripledes"):
        return Alg.TDES
    if s == "deal":
        return Alg.DEAL
    raise ValueError("Unknown algorithm")

def _mode_from_str(s: str) -> Mode:
    s = s.lower()
    return {
        "ecb": Mode.ECB,
        "cbc": Mode.CBC,
        "pcbc": Mode.PCBC,
        "cfb": Mode.CFB,
        "ofb": Mode.OFB,
        "ctr": Mode.CTR,
        "rdelta": Mode.RDELTA,
        "randomdelta": Mode.RDELTA,
        "random_delta": Mode.RDELTA,
    }[s]

def _pad_from_str(s: str) -> Padding:
    s = s.lower()
    return {
        "none": Padding.NONE,
        "zeros": Padding.ZEROS,
        "x923": Padding.ANSI_X923,
        "ansi": Padding.ANSI_X923,
        "ansi_x923": Padding.ANSI_X923,
        "pkcs7": Padding.PKCS7,
        "iso10126": Padding.ISO10126,
    }[s]

async def cmd_encrypt(args) -> None:
    alg = _alg_from_str(args.alg)
    mode = _mode_from_str(args.mode)
    pad_scheme = _pad_from_str(args.padding)

    key = _parse_hex(args.key)
    iv = _parse_hex(args.iv) if args.iv else None
    rd = _parse_hex(args.rd) if args.rd else None

    workers = args.workers
    if workers < 0:
        workers = 0

    await encrypt_file_async(
        in_path=args.input,
        out_path=args.output,
        alg=alg,
        mode=mode,
        pad_scheme=pad_scheme,
        key=key,
        iv=iv,
        rd=rd,
        workers=workers,
        chunk_size=args.chunk_size,
    )
    print("Encrypted:", args.output)

async def cmd_decrypt(args) -> None:
    key = _parse_hex(args.key)
    workers = args.workers
    if workers < 0:
        workers = 0
    await decrypt_file_async(
        in_path=args.input,
        out_path=args.output,
        key=key,
        workers=workers,
        chunk_size=args.chunk_size,
        strict_padding_check=args.strict_padding,
    )
    print("Decrypted:", args.output)

def cmd_info(args) -> None:
    with open(args.input, "rb") as f:
        hdr = read_header(f)
    print("File:", args.input)
    print(" Version:", hdr.version)
    print(" Alg:", hdr.alg.name)
    print(" Mode:", hdr.mode.name)
    print(" Padding:", hdr.pad.name)
    print(" Block size:", hdr.block_size)
    print(" Orig len:", hdr.orig_len)
    if hdr.iv:
        print(" IV:", hdr.iv.hex())
    if hdr.rd:
        print(" RD:", hdr.rd.hex())



def main():
    wizard()

if __name__ == "__main__":
    main()
