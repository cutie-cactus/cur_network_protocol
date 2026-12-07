#!/usr/bin/env bash
# bulk-check.sh — проверка утверждений документации на БОЛЬШОМ объёме трафика.
# Короткий дамп из 14 пакетов (after.pcap) показывает картину, но не статистику.
# Здесь через туннель с обёрткой прогоняются:
#   1) ping всех размеров от 0 до максимума — на проводе побывают пакеты всех длин;
#   2) iperf3 TCP в обе стороны — сотни тысяч пакетов максимального размера.
# Всё пишется в дамп целиком (Р-15), затем tshark (консольный Wireshark) отвечает:
#   - опознал ли Wireshark хоть один пакет как WireGuard (Р-6) и соблюдается ли
#     правило Р-6 на пакетах «опасной» длины 148 и 92 байта;
#   - как распределён остаток длины пакета от деления на 16 (Р-7);
#   - как выглядит «плато» длин у пакетов максимального размера (Р-7, «Ограничения»);
#   - какими чужими именами Wireshark подписывает случайные данные (Р-19).
# Дамп большой (сотни мегабайт), поэтому лежит в run/ и после анализа удаляется;
# сводка сохраняется в captures/bulk.txt.
# Запуск: sudo scripts/bulk-check.sh     (~1 минута)
#   DURATION=8 — секунд iperf3 в каждую сторону; RATE=200M — его скорость;
#   KEEP=1 — не удалять дамп run/bulk.pcap.
source "$(dirname "$0")/common.sh"
need_root
for tool in iperf3 tshark; do
	command -v "$tool" >/dev/null || die "нет $tool"
done

DURATION=${DURATION:-8}
RATE=${RATE:-200M}
pcap="$RUN/bulk.pcap"
out="$CAPTURES/bulk.txt"
# Самый большой ping, который проходит в туннель одним пакетом: MTU туннеля
# минус 20 (IPv4) и 8 (ICMP).
max_ping=$((WG_MTU - 28))

"$ROOT/scripts/setup-netns.sh" >/dev/null
"$ROOT/scripts/up-obfuscated.sh" -q >/dev/null # -q: без построчного лога, он тут не нужен

say "пишу дамп: tcpdump на $VETH_A -> $pcap"
# -B 65536 — буфер ядра для tcpdump 64 МБ вместо 2 МБ по умолчанию. При потоке
# в десятки тысяч пакетов в секунду маленький буфер переполняется, и ядро
# молча теряет часть пакетов для дампа (самому трафику это не мешает).
start_capture "$pcap" -B 65536
trap 'kill "$TCPDUMP_PID" 2>/dev/null || true' EXIT

say "ping всех размеров 0..$max_ping байт (по одному пакету)"
for size in $(seq 0 "$max_ping"); do
	# -M do — запретить фрагментацию внутри туннеля: пакет либо проходит целиком,
	# либо ping падает, и мы узнаём, что MTU посчитан неверно.
	ns_a ping -c 1 -W 1 -q -M do -s "$size" "$TUN_B" >/dev/null || die "ping размера $size не прошёл"
done

say "iperf3 TCP: $DURATION с в каждую сторону, не быстрее $RATE бит/с"
# Скорость ограничена (-b), чтобы tcpdump успевал записывать: без ограничения
# дамп рос бы на сотню мегабайт в секунду. Сколько пакетов ядро всё же не
# успело отдать tcpdump, он печатает сам — это число попадает в сводку.
iperf_run -t "$DURATION" -b "$RATE" >/dev/null
iperf_run -t "$DURATION" -b "$RATE" -R >/dev/null

stop_capture
trap - EXIT
# tcpdump при остановке пишет в свой лог строку «N packets dropped by kernel».
lost=$(awk '/dropped by kernel/ {print $1}' "$RUN/tcpdump.log")
"$ROOT/scripts/teardown.sh" >/dev/null
give_back "$RUN"

# tshark_user (common.sh) — tshark от имени пользователя, вызвавшего sudo.
ts() { tshark_user -r "$pcap" "$@"; }

say "разбираю дамп tshark (это самая долгая часть)"
fields=$(mktemp)
trap 'rm -f "$fields"' EXIT
# Один проход по дампу: на каждый UDP-пакет — как Wireshark назвал протокол и
# длина UDP (заголовок 8 байт + нагрузка).
ts -Y udp -T fields -e _ws.col.protocol -e udp.length >"$fields"
# Второй проход: сколько пакетов начинается с байта 1..4 (тип сообщения WireGuard).
first_byte=$(ts -Y 'udp.payload[0] >= 1 && udp.payload[0] <= 4' | wc -l)
# Правило Р-6 на деле. Пакет длиной ровно 148 байт с первым байтом 1 Wireshark
# принял бы за Handshake Initiation, длиной ровно 92 с первым байтом 2 — за
# Handshake Response. Считаем, сколько в дампе пакетов такой длины и сколько
# из них начинается с «опасного» байта (должно быть 0; без правила — каждый 256-й).
# udp.length включает 8 байт заголовка UDP: 156 = 148 + 8, 100 = 92 + 8.
len148=$(ts -Y 'udp.length == 156' | wc -l)
len148_type1=$(ts -Y 'udp.length == 156 && udp.payload[0] == 1' | wc -l)
len92=$(ts -Y 'udp.length == 100' | wc -l)
len92_type2=$(ts -Y 'udp.length == 100 && udp.payload[0] == 2' | wc -l)

{
	echo "Проверка на большом объёме: $(date '+%F %T'), ping 0..$max_ping + iperf3 TCP $DURATION с в каждую сторону (до $RATE бит/с), MTU туннеля $WG_MTU, добивка $JMIN..$JMAX"
	echo "  пакетов, которые ядро не успело отдать tcpdump (в дамп не попали): ${lost:-?}"
	awk -F'\t' -v first_byte="$first_byte" \
		-v len148="$len148" -v len148_type1="$len148_type1" -v len92="$len92" -v len92_type2="$len92_type2" \
		-v wg_max=$((WG_MTU + 32)) -v fixed=49 -v jmin="$JMIN" -v jmax="$JMAX" '
		{
			total++
			proto[$1]++
			len = $2 - 8        # длина UDP-нагрузки = пакет обёртки
			rem[len % 16]++
			# «Плато»: пакеты WireGuard максимального размера (MTU + 32) с добивкой.
			if (len >= fixed + wg_max + jmin && len <= fixed + wg_max + jmax) {
				plateau++
				hist[len]++
			}
		}
		END {
			printf "  всего UDP-пакетов: %d\n", total
			printf "  как Wireshark опознал протокол (колонка Protocol):\n"
			# В имени протокола бывает пробел («MPEG TS»), поэтому столбцы для
			# sort разделяем табуляцией (-t), а не пробелами.
			sorter = "sort -t \"\t\" -k2 -rn"
			for (p in proto) printf "    %-12s\t%d\n", p, proto[p] | sorter
			close(sorter)
			printf "  опознано как WireGuard: %d\n", proto["WireGuard"] + 0
			printf "  пакетов с первым байтом 1..4: %d (%.2f %%; у случайного байта — 4/256 = 1.56 %%)\n", first_byte, 100 * first_byte / total
			printf "  пакетов длиной ровно 148 байт: %d, из них с первым байтом 1: %d (без правила Р-6 ожидалось бы ~%.0f)\n", len148, len148_type1, len148 / 256
			printf "  пакетов длиной ровно 92 байта: %d, из них с первым байтом 2: %d (без правила Р-6 ожидалось бы ~%.0f)\n", len92, len92_type2, len92 / 256
			# Длину 92 на проводе даёт только keepalive (32 + 49 + добивка 11), а ping
			# и iperf3 его не порождают. Этот случай проверяет тест
			# TestWrapAvoidsWireGuardLookalike.
			if (len92 == 0) printf "    (таких пакетов в этом трафике нет: длину 92 даёт только keepalive; случай проверяет go test)\n"
			printf "  остаток длины пакета от деления на 16 (у равномерного — по %.2f %%):\n", 100 / 16
			min = total; max = 0
			for (r = 0; r < 16; r++) {
				printf "    %2d: %6d  %.2f %%\n", r, rem[r], 100 * rem[r] / total
				if (rem[r] < min) min = rem[r]
				if (rem[r] > max) max = rem[r]
			}
			printf "    самый частый остаток встречается в %.3f раза чаще самого редкого\n", max / min
			lo = fixed + wg_max + jmin; hi = fixed + wg_max + jmax
			printf "  плато: пакетов длиной %d..%d байт — %d (%.1f %% всех)\n", lo, hi, plateau, 100 * plateau / total
			min = plateau; max = 0
			for (l = lo; l <= hi; l++) {
				if (hist[l] < min) min = hist[l]
				if (hist[l] > max) max = hist[l]
			}
			printf "    на каждую из %d длин приходится от %d до %d пакетов (в среднем %.0f)\n", hi - lo + 1, min, max, plateau / (hi - lo + 1)
		}' "$fields"
	echo "  IP-фрагментов в дампе: $(ts -Y 'ip.flags.mf == 1 || ip.frag_offset > 0' | wc -l)"
} | tee "$out"
give_back "$CAPTURES"

if [[ ${KEEP:-} == 1 ]]; then
	say "дамп оставлен: $pcap ($(du -h "$pcap" | cut -f1))"
else
	rm -f "$pcap"
fi
say "сводка сохранена в captures/bulk.txt"
