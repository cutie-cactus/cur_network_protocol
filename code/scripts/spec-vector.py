#!/usr/bin/env python3
"""spec-vector.py — независимая сверка контрольного примера из SPEC.md, раздел 10.

Пакеты из примера собираются заново по тексту спецификации, без кода на Go:
  - ключи — hmac и hashlib из стандартной библиотеки;
  - шифр — XChaCha20-Poly1305: HChaCha20 написан здесь вручную по
    draft-irtf-cfrg-xchacha и проверен его тест-вектором, ChaCha20-Poly1305
    (RFC 8439) взят из библиотеки cryptography.
Если результат совпал с SPEC.md и с константами specVector… в protocol_test.go,
значит реализация на Go делает ровно то, что написано в спецификации.

Запуск: python3 scripts/spec-vector.py     (нужен пакет python cryptography)
"""
import hashlib
import hmac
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


def xchacha20poly1305_seal(key, nonce24, plaintext, ad):
    """XChaCha20-Poly1305: подключ = HChaCha20(ключ, nonce[0:16]), затем обычный
    ChaCha20-Poly1305 с nonce = 4 нулевых байта + nonce[16:24]."""
    subkey = hchacha20(key, nonce24[:16])
    return ChaCha20Poly1305(subkey).encrypt(b"\x00" * 4 + nonce24[16:], plaintext, ad)


# 0. Проверяем самодельный HChaCha20 тест-вектором из draft-irtf-cfrg-xchacha, 2.2.1.
tv = hchacha20(bytes(range(32)), bytes.fromhex("000000090000004a0000000031415927"))
if tv.hex() != "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc":
    sys.exit("HChaCha20 не прошёл тест-вектор из draft-irtf-cfrg-xchacha")

# ---- исходные данные примера (SPEC, раздел 10) ----
psk = bytes(range(32))           # PresharedKey = 00 01 … 1f
session = 0x01020304

# ---- ключ направления «клиент → сервер» (SPEC, раздел 3) ----
k_aead = hmac.new(psk, b"obfs v4 aead client->server", hashlib.sha256).digest()
nonce = bytes(range(0x40, 0x58))                         # 40 41 … 57 (в жизни случайный)


def header(msg_type, phase, seq):
    """Заголовок (SPEC, раздел 4): 0011 | фаза | тип, сессия, номер пакета."""
    return struct.pack(">BII", 0x30 | (phase << 3) | msg_type, session, seq)


def seal(hdr, plain):
    """Пакет (SPEC, раздел 4): заголовок, nonce, шифротекст с тегом; заголовок — AD."""
    return hdr + nonce + xchacha20poly1305_seal(k_aead, nonce, plain, hdr)


# ---- 1. ДАННЫЕ, правило №1 = З3 М1 Р (фаза 1), номер пакета 1 ----
wg = bytes.fromhex("04000000a0a1a2a3a4a5a6a7a8a9aaab")   # пакет WireGuard, тип 4
seq = 1
mask = (seq * 0x9E3779B1) % 2**32                        # З3: маска от номера пакета
body = struct.pack(">I", struct.unpack(">I", wg[:4])[0] ^ mask) + wg[4:]
body = body[::-1]                                        # реверс
junk = bytes({1: 40, 2: 24, 3: 8, 4: 12}[wg[0]])         # М1 для T=4 — 12 нулевых байт
data = seal(header(0, 1, seq), bytes([len(junk)]) + body + junk)

# ---- 2. СМЕНА: правило №2 = З2 М3 −, номер пакета 2, мусора 0 ----
plain = bytes([0]) + bytes([2, 2, 3, 0])                 # J=0 | номер 2, З2, М3, без реверса
change = seal(header(1, 0, 2), plain)

print("K_aead_cs =", k_aead.hex())
print("ДАННЫЕ =", data.hex(), f"({len(data)} байт)")
print("СМЕНА  =", change.hex(), f"({len(change)} байт)")

# ---- сверка с константами из теста на Go ----
src = open(__file__.rsplit("/scripts/", 1)[0] + "/protocol_test.go", encoding="utf-8").read()
want = {"specVectorAeadCS": k_aead, "specVectorData": data, "specVectorChange": change}
ok = all(f'= "{v.hex()}"' in src.split(name, 1)[1].split("\n", 1)[0] for name, v in want.items())
print("совпадает с protocol_test.go:", "да" if ok else "НЕТ")
sys.exit(0 if ok else 1)
