#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
rc4_async.py — учебная реализация RC4 с асинхронной обработкой файлов.

RC4 — потоковый шифр: выполняется XOR входных данных с ключевым потоком.
Операция одна и та же для "шифрования" и "расшифрования":
    out = in XOR keystream

Если применить программу второй раз к результату с тем же ключом,
получится исходный файл.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass


@dataclass
class RC4State:
    S: list[int]
    i: int
    j: int


class RC4:
    def __init__(self, key: bytes):
        if not (1 <= len(key) <= 256):
            raise ValueError("Ключ RC4 должен иметь длину 1..256 байт.")
        self.state = self._ksa(key)

    @staticmethod
    def _ksa(key: bytes) -> RC4State:
        S = list(range(256))
        j = 0
        L = len(key)
        for i in range(256):
            j = (j + S[i] + key[i % L]) % 256
            S[i], S[j] = S[j], S[i]
        return RC4State(S=S, i=0, j=0)

    @staticmethod
    def _prga_next(state: RC4State) -> int:
        state.i = (state.i + 1) % 256
        state.j = (state.j + state.S[state.i]) % 256
        state.S[state.i], state.S[state.j] = state.S[state.j], state.S[state.i]
        t = (state.S[state.i] + state.S[state.j]) % 256
        return state.S[t]

    def process(self, data: bytes) -> bytes:
        out = bytearray(len(data))
        st = self.state
        for idx, b in enumerate(data):
            out[idx] = b ^ self._prga_next(st)
        return bytes(out)


async def rc4_file_async(
    in_path: str,
    out_path: str,
    key: bytes,
    chunk_size: int = 4 * 1024 * 1024,
) -> None:
    """
    Асинхронная обработка файла:
    чтение чанками -> RC4 -> запись.
    Реальный I/O выполняется в отдельном потоке через asyncio.to_thread.
    """

    def _do():
        rc4 = RC4(key)
        with open(in_path, "rb") as fin, open(out_path, "wb") as fout:
            while True:
                chunk = fin.read(chunk_size)
                if not chunk:
                    break
                fout.write(rc4.process(chunk))

    await asyncio.to_thread(_do)


def _prompt(msg: str) -> str:
    return input(msg).strip()


def _prompt_key_bytes() -> bytes:
    while True:
        s = _prompt("Ключ (строка): ")
        if s == "":
            print("Пустой ключ недопустим.")
            continue
        k = s.encode("utf-8")
        if len(k) > 256:
            print(f"Слишком длинный ключ: {len(k)} байт. Нужно <= 256 байт (в UTF-8).")
            continue
        return k


def main() -> None:
    in_path = _prompt("Входной файл: ")
    out_path = _prompt("Выходной файл: ")
    key = _prompt_key_bytes()

    asyncio.run(rc4_file_async(in_path, out_path, key))
    print("OK")


if __name__ == "__main__":
    main()
