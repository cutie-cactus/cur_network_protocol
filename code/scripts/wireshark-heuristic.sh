#!/usr/bin/env bash
# wireshark-heuristic.sh — опытом показать, что именно Wireshark считает
# WireGuard (и QUIC). Скрипт собирает дамп из подогнанных UDP-пакетов —
# нужный первый байт, нужная длина, остальное случайно — и печатает, как
# установленный Wireshark (tshark) подписал каждый. Так утверждения из
# документации про эвристику (SPEC, раздел 4; EXPLANATION, раздел 3) проверяются на
# той версии Wireshark, что стоит на машине, а не «по исходникам».
# Запуск (root и стенд не нужны): scripts/wireshark-heuristic.sh
#   --stats — дополнительно замерить на случайных данных, как часто срабатывают
#             ЧУЖИЕ эвристики (Р-19); ~1 минута, результат в captures/heuristic.txt
source "$(dirname "$0")/common.sh"
command -v tshark >/dev/null || die "нет tshark"
command -v python3 >/dev/null || die "нужен python3"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

say "версия: $(tshark -v 2>/dev/null | head -1)"
# Наш диссектор загружаем и выключаем (как tshark_plain в common.sh): если он
# установлен в плагины, иначе подхватил бы подогнанные пакеты на порту 40000.
python3 -I - "$work/heur.pcap" "$LUA" <<-'PY'
	import os, struct, subprocess, sys
	path = sys.argv[1]

	# (описание, первый байт, длина UDP-нагрузки, обнулить ли байты 1-3).
	# Первый байт пакета obfs — 0x30–0x34 или 0x38, то есть никогда не 1–4 (SPEC, раздел 4);
	# здесь видно, что нужно Wireshark, чтобы назвать пакет WireGuard.
	cases = [
	    ("тип 1, длина 148, байты 1-3 случайные", 1, 148, False),
	    ("тип 1, длина 149, байты 1-3 нули",      1, 149, True),
	    ("тип 2, длина 92, байты 1-3 случайные",  2, 92,  False),
	    ("тип 2, длина 93, байты 1-3 нули",       2, 93,  True),
	    ("тип 3, длина 64, байты 1-3 нули",       3, 64,  True),
	    ("тип 3, длина 64, байты 1-3 случайные",  3, 64,  False),
	    ("тип 3, длина 65, байты 1-3 нули",       3, 65,  True),
	    ("тип 4, длина 200, байты 1-3 нули",      4, 200, True),
	    ("тип 4, длина 32, байты 1-3 нули",       4, 32,  True),
	    ("тип 4, длина 31, байты 1-3 нули",       4, 31,  True),
	    ("тип 4, длина 200, байты 1-3 случайные", 4, 200, False),
	    ("тип 0, длина 148, байты 1-3 нули",      0, 148, True),
	    ("тип 5, длина 148, байты 1-3 нули",      5, 148, True),
	    ("0x30 (ДАННЫЕ obfs, фаза 0), длина 175",  0x30, 175, False),
	    ("0x38 (ДАННЫЕ obfs, фаза 1), длина 166",  0x38, 166, False),
	    ("0x31 (СМЕНА obfs), длина 60",            0x31, 60,  False),
	]

	def record(host, payload):
	    """Одна запись pcap: IPv4 + UDP 40001 -> 40000 + нагрузка. У каждого
	    host свой адрес отправителя, то есть свой «разговор» для Wireshark."""
	    udp = struct.pack(">HHHH", 40001, 40000, 8 + len(payload), 0)
	    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 28 + len(payload), 0, 0x4000, 64, 17, 0,
	                     bytes([10, 50, 0, host]), bytes([10, 200, 0, 2]))
	    pkt = ip + udp + payload
	    return struct.pack("<IIII", host, 0, len(pkt), len(pkt)) + pkt

	def random_payload(first, size, zeros):
	    p = bytearray(os.urandom(size))
	    p[0] = first
	    if zeros:
	        p[1:4] = b"\0\0\0"
	    else:
	        while p[1:4] == b"\0\0\0":      # «случайные» не должны случайно оказаться нулями
	            p[1:4] = os.urandom(3)
	    return bytes(p)

	with open(path, "wb") as f:
	    # Заголовок pcap; 101 = LINKTYPE_RAW: кадр начинается сразу с заголовка IP.
	    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
	    for i, (_, first, size, zeros) in enumerate(cases):
	        f.write(record(1 + i, random_payload(first, size, zeros)))
	    # «Прилипание»: в ОДНОМ разговоре сначала пакет, похожий на Handshake
	    # Initiation, затем пакеты по 300 байт с разным первым байтом.
	    sticky = [4, 2, 9]
	    f.write(record(100, random_payload(1, 148, False)))
	    for first in sticky:
	        f.write(record(100, random_payload(first, 300, False)))
	    # Пакет, похожий на длинный заголовок QUIC: старший бит первого байта,
	    # «версия» вида 0x?a?a?a?a (зарезервирована в QUIC для проверки
	    # согласования версий), длины идентификаторов соединения не больше 20.
	    q = bytearray(os.urandom(300))
	    q[0] = 0xC3
	    q[1:5] = b"\x1a\x2a\x3a\x4a"
	    q[5] = 8          # длина идентификатора получателя
	    q[14] = 8         # длина идентификатора отправителя
	    f.write(record(200, bytes(q)))
	    # «Прилипание» QUIC: в том же разговоре следом три полностью случайных пакета.
	    for _ in range(3):
	        r = bytearray(os.urandom(300))
	        r[0] &= 0x7F  # старший бит снят: сам по себе пакет на начало QUIC не похож
	        f.write(record(200, bytes(r)))
	    # MPEG TS: Wireshark узнаёт его по байту 0x47 в начале каждого блока по 188
	    # байт. Случайный пакет длиной ровно 188 с первым байтом 0x47 — уже «MPEG TS».
	    for host, size in ((210, 188), (211, 189)):
	        m = bytearray(os.urandom(size))
	        m[0] = 0x47
	        f.write(record(host, bytes(m)))

	# Имя протокола может содержать пробел («MPEG TS»), поэтому делим по строкам.
	out = subprocess.run(["tshark", "-X", "lua_script:" + sys.argv[2], "--disable-protocol", "obfs",
	                      "-r", path, "-T", "fields", "-e", "_ws.col.protocol"],
	                     capture_output=True, text=True).stdout.splitlines()
	print("  по одному пакету на разговор:")
	for (name, *_), proto in zip(cases, out):
	    print(f"    {name:40s} -> {proto}")
	rest = out[len(cases):]
	print("  один разговор: сначала пакет «тип 1, длина 148», потом по 300 байт со случайными байтами 1-3:")
	print(f"    {'тип 1, длина 148':40s} -> {rest[0]}")
	for first, proto in zip(sticky, rest[1:]):
	    print(f"    {'первый байт %d' % first:40s} -> {proto}")
	quic = rest[1 + len(sticky):]
	print("  пакет, подогнанный под длинный заголовок QUIC, и три случайных пакета в том же разговоре:")
	print(f"    {'старший бит + версия 0x?a?a?a?a':40s} -> {quic[0]}")
	for proto in quic[1:4]:
	    print(f"    {'случайный пакет следом':40s} -> {proto}")
	print("  чужая эвристика MPEG TS (байт 47 в начале блока из 188 байт):")
	print(f"    {'первый байт 47, длина 188':40s} -> {quic[4]}")
	print(f"    {'первый байт 47, длина 189':40s} -> {quic[5]}")
PY

[[ ${1:-} == --stats ]] || exit 0

# ---- Статистика чужих эвристик (Р-19) ----
# Два дампа из синтетических пакетов. У каждого пакета свой адрес отправителя,
# то есть свой «разговор»: иначе один принятый пакет «прилипал» бы к соседним
# и счёт был бы завышен.
#   1) 100 000 пакетов, подогнанных под первые два условия эвристики QUIC
#      (старший бит первого байта и «версия» вида 0x?a?a?a?a), остальное случайно.
#      Доля принятых — это третье условие: два байта «длин идентификаторов» <= 20.
#   2) 1 000 000 полностью случайных пакетов по 200 байт: сколько из них Wireshark
#      подпишет именем какого-нибудь протокола.
#   3) 100 000 таких же случайных пакетов, но на порт 7001 из ТЗ: Wireshark
#      привязывает порты 7000–7009 к протоколу AFS (RX), Р-11.
say "статистика чужих эвристик на случайных данных (около минуты)"
out="$CAPTURES/heuristic.txt"
mkdir -p "$CAPTURES"
{
	echo "Чужие эвристики на случайных данных: $(date '+%F'), $(tshark -v 2>/dev/null | head -1)"
	python3 -I - "$work" "$LUA" <<-'PY'
		import collections, os, struct, subprocess, sys
		work = sys.argv[1]

		def write_pcap(path, count, size, quic_like, dport=40000):
		    with open(path, "wb") as f:
		        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
		        for i in range(count):
		            p = bytearray(os.urandom(size))
		            if quic_like:
		                p[0] |= 0x80                      # длинный заголовок QUIC
		                for k in range(1, 5):             # версия 0x?a?a?a?a
		                    p[k] = (p[k] & 0xF0) | 0x0A
		            udp = struct.pack(">HHHH", 40001, dport, 8 + size, 0)
		            src = bytes([10, (i >> 16) & 255, (i >> 8) & 255, i & 255])
		            ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 28 + size, 0, 0x4000, 64, 17, 0,
		                             src, bytes([10, 200, 0, 2]))
		            pkt = ip + udp + bytes(p)
		            f.write(struct.pack("<IIII", i // 1000, i % 1000, len(pkt), len(pkt)) + pkt)

		def tally(path):
		    out = subprocess.run(["tshark", "-X", "lua_script:" + sys.argv[2], "--disable-protocol", "obfs",
		                          "-r", path, "-T", "fields", "-e", "_ws.col.protocol"],
		                         capture_output=True, text=True).stdout.splitlines()
		    return collections.Counter(out)

		n = 100_000
		write_pcap(f"{work}/quic.pcap", n, 200, True)
		got = tally(f"{work}/quic.pcap")["QUIC"]
		print(f"  1) пакеты со старшим битом и версией 0x?a?a?a?a: {n}, принято за QUIC: {got} ({100 * got / n:.2f} %)")
		print(f"     расчёт: (21/256)^2 = {100 * (21 / 256) ** 2:.2f} %; вероятность на случайный пакет: 1/2 * 2^-16 * эта доля")
		os.remove(f"{work}/quic.pcap")

		n = 1_000_000
		write_pcap(f"{work}/random.pcap", n, 200, False)
		names = tally(f"{work}/random.pcap")
		foreign = n - names["UDP"]
		print(f"  2) случайные пакеты по 200 байт: {n}, подписаны не как UDP: {foreign} (1 из {n // max(foreign, 1)})")
		for name, count in names.most_common():
		    if name != "UDP":
		        print(f"       {name:12s} {count}")
		print(f"     из них WireGuard: {names['WireGuard']}, QUIC: {names['QUIC']}")
		os.remove(f"{work}/random.pcap")

		n = 100_000
		write_pcap(f"{work}/port7001.pcap", n, 200, False, dport=7001)
		names = tally(f"{work}/port7001.pcap")
		foreign = n - names["UDP"]
		print(f"  3) те же случайные пакеты на порт 7001 (порт сервера-прокси из ТЗ): {n}, подписаны не как UDP: {foreign} ({100 * foreign / n:.1f} %)")
		for name, count in names.most_common(4):
		    if name != "UDP":
		        print(f"       {name:12s} {count}")
	PY
} | tee "$out"
say "результат сохранён в captures/heuristic.txt"
