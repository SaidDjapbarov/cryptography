#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
dh_demo.py — учебная реализация протокола Диффи–Хеллмана (DH) и демонстрация
распределения ключа для симметричного шифра.

Схема:
1) Выбираем параметры группы (p, g). Здесь используется фиксированная MODP-группа 2048 бит (RFC 3526, group 14).
2) Алиса выбирает секрет a, вычисляет A = g^a mod p и отправляет A.
3) Боб выбирает секрет b, вычисляет B = g^b mod p и отправляет B.
4) Алиса вычисляет s = B^a mod p, Боб вычисляет s = A^b mod p. Получается общий секрет s.
5) Из s получаем ключ нужной длины через KDF (на SHA-256).
6) Демонстрация: используем полученный ключ как ключ RC4 и показываем, что Боб корректно расшифровывает.

Примечание по безопасности:
- Это демонстрация. В реальных протоколах DH обязательно дополняют аутентификацией (подписи/сертификаты),
  иначе возможна MITM-атака.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass


# MODP Group 14 (2048-bit) prime from RFC 3526
_P_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
P = int(_P_HEX, 16)
G = 2


def _int_to_bytes(x: int, size: int | None = None) -> bytes:
    if x < 0:
        raise ValueError("negative int")
    if size is None:
        size = (x.bit_length() + 7) // 8 or 1
    return x.to_bytes(size, "big")


def kdf_sha256_expand(shared_secret: int, out_len: int, info: bytes = b"DH-DEMO") -> bytes:
    """
    Простой KDF-расширитель на SHA-256 (учебный):
    K = H(s || info || counter) || H(s || info || counter+1) || ...
    """
    if out_len <= 0:
        raise ValueError("out_len must be > 0")

    # фиксируем длину в байтах по модулю p, чтобы представление было однозначным
    s_bytes = _int_to_bytes(shared_secret, size=(P.bit_length() + 7) // 8)

    out = bytearray()
    counter = 1
    while len(out) < out_len:
        h = hashlib.sha256()
        h.update(s_bytes)
        h.update(info)
        h.update(counter.to_bytes(4, "big"))
        out.extend(h.digest())
        counter += 1

    return bytes(out[:out_len])


@dataclass
class DHKeyPair:
    private: int
    public: int


def dh_generate_keypair() -> DHKeyPair:
    # секрет выбираем в [2, p-2]
    a = secrets.randbelow(P - 3) + 2
    A = pow(G, a, P)
    return DHKeyPair(private=a, public=A)


def dh_shared_secret(their_public: int, my_private: int) -> int:
    if not (2 <= their_public <= P - 2):
        raise ValueError("bad public value")
    return pow(their_public, my_private, P)


# --- Минимальная RC4 для демонстрации использования полученного ключа ---

class RC4:
    def __init__(self, key: bytes):
        if not (1 <= len(key) <= 256):
            raise ValueError("RC4 key length must be 1..256 bytes")
        self.S = list(range(256))
        j = 0
        for i in range(256):
            j = (j + self.S[i] + key[i % len(key)]) % 256
            self.S[i], self.S[j] = self.S[j], self.S[i]
        self.i = 0
        self.j = 0

    def _next(self) -> int:
        self.i = (self.i + 1) % 256
        self.j = (self.j + self.S[self.i]) % 256
        self.S[self.i], self.S[self.j] = self.S[self.j], self.S[self.i]
        t = (self.S[self.i] + self.S[self.j]) % 256
        return self.S[t]

    def process(self, data: bytes) -> bytes:
        out = bytearray(len(data))
        for idx, b in enumerate(data):
            out[idx] = b ^ self._next()
        return bytes(out)


def _prompt(msg: str) -> str:
    return input(msg).strip()


def _choose_key_len() -> int:
    print("Длина ключа, который будем 'распределять' (в байтах):")
    print(" 1) DES: 8")
    print(" 2) TripleDES: 16")
    print(" 3) TripleDES: 24")
    print(" 4) DEAL: 16")
    print(" 5) DEAL: 24")
    print(" 6) DEAL: 32")
    print(" 7) RC4 demo: 16")
    mapping = {
        "1": 8,
        "2": 16,
        "3": 24,
        "4": 16,
        "5": 24,
        "6": 32,
        "7": 16,
    }
    while True:
        c = _prompt("Выбор: ")
        if c in mapping:
            return mapping[c]
        print("Неверный ввод.")


def main() -> None:
    key_len = _choose_key_len()

    # 1) Генерация пар ключей
    alice = dh_generate_keypair()
    bob = dh_generate_keypair()

    # 2) "Обмен" открытыми значениями A и B
    A = alice.public
    B = bob.public

    # 3) Вычисление общего секрета
    s_alice = dh_shared_secret(B, alice.private)
    s_bob = dh_shared_secret(A, bob.private)

    if s_alice != s_bob:
        raise RuntimeError("Shared secret mismatch (should not happen).")

    shared = s_alice

    # 4) Получение ключа нужной длины из shared secret
    key = kdf_sha256_expand(shared, key_len)

    # Короткий вывод для контроля
    print("A (Alice public) =", hex(A)[:66] + "...")
    print("B (Bob public)   =", hex(B)[:66] + "...")
    print("KDF key          =", key.hex())

    # 5) Демонстрация использования ключа (на RC4, как на любом симметричном шифре)
    msg = _prompt("Сообщение для демонстрации: ").encode("utf-8")

    c = RC4(key).process(msg)        # "шифрование"
    m2 = RC4(key).process(c)         # "расшифрование" тем же ключом

    print("Cipher (hex)     =", c.hex())
    print("Decrypted        =", m2.decode("utf-8", errors="replace"))

    if m2 != msg:
        raise RuntimeError("Decrypt mismatch.")

    print("OK")


if __name__ == "__main__":
    main()
