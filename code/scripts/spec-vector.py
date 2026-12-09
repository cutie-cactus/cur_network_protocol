#!/usr/bin/env python3
"""spec-vector.py — независимая сверка контрольного примера из SPEC.md, раздел 10.

Пакет из примера собирается заново по тексту спецификации, без кода на Go,
только стандартной библиотекой Python (hmac, hashlib). Если результат совпал
с SPEC.md и с константами specVectorKcs / specVectorWire в protocol_test.go,
значит реализация на Go делает ровно то, что написано в спецификации.

Запуск: python3 scripts/spec-vector.py
"""
import hashlib
import hmac
import struct
import sys

# ---- исходные данные примера (SPEC, раздел 10) ----
psk = bytes(range(32))                                    # PresharedKey = 00 01 … 1f
session, seq, rule_num = 0x01020304, 1, 1                 # сессия, номер пакета, номер правила
wg = bytes.fromhex("04000000a0a1a2a3a4a5a6a7a8a9aaab")    # пакет WireGuard, тип 4
junk = b"\xee" * 12                                       # М1 для типа 4 — 12 байт

# ---- ключ направления «клиент → сервер» (SPEC, раздел 3) ----
k_cs = hmac.new(psk, b"obfs v3 client->server", hashlib.sha256).digest()

# ---- правило З3 М1 Р (SPEC, раздел 6) ----
# Шаг 1, подмена: первые 4 байта «T 00 00 00» XOR маска от номера пакета.
mask = (seq * 0x9E3779B1) % 2**32
first = struct.unpack(">I", wg[:4])[0] ^ mask
body = struct.pack(">I", first) + wg[4:]
# Шаг 2, реверс.
body = body[::-1]
# Шаг 3, мусор: М1 для T=4 — 12 байт.
assert len(junk) == {1: 40, 2: 24, 3: 8, 4: 12}[wg[0]]

# ---- заголовок (SPEC, раздел 4): вер/тип, правило, сессия, номер, длина мусора ----
header = struct.pack(">BBIIB", 0x30, rule_num, session, seq, len(junk))
unsigned = header + body + junk
tag = hmac.new(k_cs, unsigned, hashlib.sha256).digest()[:16]
packet = unsigned + tag

print("K_cs  =", k_cs.hex())
print("пакет =", packet.hex(), f"({len(packet)} байт)")
print("  заголовок", header.hex())
print("  тело     ", body.hex())
print("  мусор    ", junk.hex())
print("  тег      ", tag.hex())

# ---- сверка с константами из теста на Go ----
src = open(__file__.rsplit("/scripts/", 1)[0] + "/protocol_test.go", encoding="utf-8").read()
ok = f'specVectorKcs  = "{k_cs.hex()}"' in src and f'specVectorWire = "{packet.hex()}"' in src
print("совпадает с protocol_test.go:", "да" if ok else "НЕТ")
sys.exit(0 if ok else 1)
