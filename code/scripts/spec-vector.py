#!/usr/bin/env python3
"""spec-vector.py — независимая сверка контрольного примера из SPEC.md, раздел 8.

Пакет из примера собирается заново, без кода на Go:
  - HChaCha20 (получение подключа из ключа и первых 16 байт nonce) написан
    здесь вручную по draft-irtf-cfrg-xchacha и проверен тест-вектором из его
    раздела 2.2.1;
  - ChaCha20-Poly1305 (RFC 8439) взят из библиотеки cryptography.
Если результат совпал с SPEC.md и с константой specVectorWire в obfs_test.go,
значит реализация на Go делает ровно то, что написано в спецификации.

Запуск: python3 scripts/spec-vector.py     (нужен пакет python cryptography)
"""
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


def rotl(v, n):
    """Циклический сдвиг 32-битного числа влево на n бит."""
    return ((v << n) & 0xFFFFFFFF) | (v >> (32 - n))


def quarter_round(s, a, b, c, d):
    """Четверть-раунд ChaCha (RFC 8439, раздел 2.1)."""
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ^ s[c], 7)


def hchacha20(key, nonce16):
    """HChaCha20: 20 раундов ChaCha над (константы, ключ, 16 байт nonce);
    результат — слова 0..3 и 12..15 состояния, без сложения с исходным."""
    s = list(struct.unpack("<4I", b"expand 32-byte k")) \
        + list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))
    for _ in range(10):  # 10 двойных раундов = 20 раундов
        quarter_round(s, 0, 4, 8, 12); quarter_round(s, 1, 5, 9, 13)
        quarter_round(s, 2, 6, 10, 14); quarter_round(s, 3, 7, 11, 15)
        quarter_round(s, 0, 5, 10, 15); quarter_round(s, 1, 6, 11, 12)
        quarter_round(s, 2, 7, 8, 13); quarter_round(s, 3, 4, 9, 14)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


def xchacha20poly1305_seal(key, nonce24, plaintext):
    """XChaCha20-Poly1305: подключ = HChaCha20(ключ, nonce[0:16]), затем обычный
    ChaCha20-Poly1305 с nonce = 4 нулевых байта + nonce[16:24]."""
    subkey = hchacha20(key, nonce24[:16])
    return ChaCha20Poly1305(subkey).encrypt(b"\x00" * 4 + nonce24[16:], plaintext, None)


# 1. Проверяем самодельный HChaCha20 тест-вектором из draft-irtf-cfrg-xchacha, 2.2.1.
tv_key = bytes(range(32))
tv_nonce = bytes.fromhex("000000090000004a0000000031415927")
tv_want = "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
if hchacha20(tv_key, tv_nonce).hex() != tv_want:
    sys.exit("HChaCha20 не прошёл тест-вектор из draft-irtf-cfrg-xchacha")

# 2. Собираем пакет из SPEC.md, раздел 8.
key = bytes(range(32))                 # K = 00 01 02 ... 1f
nonce = bytes(range(0x40, 0x58))       # 40 41 42 ... 57
ts, pad = 1, 3
inner = bytes.fromhex("01000000")      # начало Handshake Initiation
plaintext = struct.pack(">Q", ts) + bytes([pad]) + inner + b"\x00" * pad
wire = nonce + xchacha20poly1305_seal(key, nonce, plaintext)

spec = ("404142434445464748494a4b4c4d4e4f5051525354555657"
        "d4390570d0e079178cf587beaf9c6592"
        "c759a8ae499f467adace7be6aaa0aedc")
print("HChaCha20: тест-вектор из draft-irtf-cfrg-xchacha сошёлся")
print(f"открытый текст: {plaintext.hex()}")
print(f"пакет ({len(wire)} байт): {wire.hex()}")
if wire.hex() != spec:
    sys.exit("НЕ совпало с SPEC.md, раздел 8")
print("совпало с SPEC.md, раздел 8")
