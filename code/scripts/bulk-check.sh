#!/usr/bin/env bash
# bulk-check.sh — проверка протокола на БОЛЬШОМ объёме трафика и при частой
# смене правил. Короткий дамп after.pcap показывает картину, но не статистику.
# Через туннель абонента A прогоняются:
#   1) ping всех размеров от 0 до максимума — на проводе побывают пакеты всех
#      длин, и каждый должен пройти без фрагментации (MTU, SPEC, раздел 9);
#   2) iperf3 TCP в обе стороны — сотни тысяч пакетов максимального размера.
# Всё это время абонент A меняет правило раз в секунду по команде (SIGUSR1),
# так что трафик идёт через многие из 18 комбинаций и через сами переходы.
# Дамп пишется целиком (Р-15), затем tshark отвечает:
#   - опознал ли Wireshark без диссектора хоть один пакет как WireGuard;
#   - с диссектором: сколько было смен правил и все ли пакеты ДАННЫЕ
#     распаковались в WireGuard (ни одного «незнакомого правила»);
#   - сколько пакетов выбросили сами прокси (из их итоговой статистики).
# Дамп большой (сотни мегабайт), поэтому лежит в run/ и после анализа удаляется;
# сводка сохраняется в captures/bulk.txt.
# Запуск: sudo scripts/bulk-check.sh     (~1–2 минуты)
#   DURATION=8 — секунд iperf3 в каждую сторону; RATE=200M — его скорость;
#   KEEP=1 — не удалять дамп run/bulk.pcap;
#   scripts/bulk-check.sh --analyze — только разобрать оставленный дамп заново
#   (root не нужен).
source "$(dirname "$0")/common.sh"
for tool in iperf3 tshark; do
	command -v "$tool" >/dev/null || die "нет $tool"
done
analyze_only=
[[ ${1:-} == --analyze ]] && analyze_only=1
[[ -n $analyze_only ]] || need_root

DURATION=${DURATION:-8}
RATE=${RATE:-200M}
pcap="$RUN/bulk.pcap"
out="$CAPTURES/bulk.txt"
# Самый большой ping, который проходит в туннель одним пакетом: MTU туннеля
# минус 20 (IPv4) и 8 (ICMP).
max_ping=$((WG_MTU - 28))

lost="?"
if [[ -z $analyze_only ]]; then
	"$ROOT/scripts/setup-netns.sh" >/dev/null
	"$ROOT/scripts/up-obfuscated.sh" -q --only-a >/dev/null # -q: без строки лога на каждый пакет

	say "пишу дамп: tcpdump на $BR -> $pcap"
	# -B 65536 — буфер ядра для tcpdump 64 МБ вместо 2 МБ по умолчанию: при
	# десятках тысяч пакетов в секунду маленький буфер переполняется, и ядро молча
	# теряет часть пакетов для дампа (самому трафику это не мешает).
	start_capture "$pcap" -B 65536

	# Смена правила раз в секунду, пока идёт трафик.
	(while true; do
		sleep 1
		change_rule a 2>/dev/null || exit 0
	done) &
	changer=$!
	trap 'kill "$changer" "$TCPDUMP_PID" 2>/dev/null || true' EXIT

	say "ping всех размеров 0..$max_ping байт (по одному пакету)"
	for size in $(seq 0 "$max_ping"); do
		# -M do — запретить фрагментацию внутри туннеля: пакет либо проходит целиком,
		# либо ping падает, и мы узнаём, что MTU посчитан неверно.
		ns_a ping -c 1 -W 1 -q -M do -s "$size" "$TUN_B" >/dev/null || die "ping размера $size не прошёл"
	done

	say "iperf3 TCP: $DURATION с в каждую сторону, не быстрее $RATE бит/с"
	# Скорость ограничена (-b), чтобы tcpdump успевал записывать.
	iperf_run -t "$DURATION" -b "$RATE" >/dev/null
	iperf_run -t "$DURATION" -b "$RATE" -R >/dev/null

	kill "$changer"
	stop_capture
	trap - EXIT
	lost=$(awk '/dropped by kernel/ {print $1}' "$RUN/tcpdump.log")
	"$ROOT/scripts/teardown.sh" >/dev/null # прокси при остановке пишут итоговую статистику
	give_back "$RUN"
	echo "$lost" >"$RUN/bulk-lost.txt" # для повторного разбора (--analyze)
fi
[[ -r $pcap ]] || die "нет дампа $pcap (он остаётся только с KEEP=1)"
lost=$(cat "$RUN/bulk-lost.txt" 2>/dev/null || echo "?")

ts() { tshark_plain -r "$pcap" "$@"; } # без диссектора (как в analyze.sh)
tso() { tshark_user -X lua_script:"$LUA" -o "obfs.keylog:$KEYLOG" -r "$pcap" "$@"; } # с журналом ключей
say "разбираю дамп tshark (это самая долгая часть)"
{
	echo "Проверка на большом объёме: $(date '+%F %T'), ping 0..$max_ping + iperf3 TCP $DURATION с в каждую сторону (до $RATE бит/с), MTU туннеля $WG_MTU, смена правила раз в секунду"
	echo "  пакетов, которые ядро не успело отдать tcpdump (в дамп не попали): ${lost:-?}"
	echo "  без диссектора obfs — как Wireshark опознал протокол (колонка Protocol):"
	ts -Y udp -T fields -e _ws.col.protocol | sort | uniq -c | sort -rn | awk '{printf "    %-12s %d\n", $2, $1}'
	echo "  опознано как WireGuard: $(ts -Y wg | wc -l)"
	echo "  IP-фрагментов: $(ts -Y 'ip.flags.mf == 1 || ip.frag_offset > 0' | wc -l)"
	# Wireshark не запускает скрипты Lua от root (под sudo tshark_user
	# запускает tshark от имени пользователя, а под настоящим root — нет).
	if [[ $EUID -eq 0 && -z ${SUDO_USER:-} ]]; then
		echo "  с диссектором obfs: пропущено — от root диссектор Lua не загружается; повтори scripts/bulk-check.sh --analyze от пользователя (нужен KEEP=1)"
	else
	# Один проход с диссектором: тип, правило, распакован ли, длина.
	tso -Y obfs -T fields -e obfs.type -e obfs.used_rule -e obfs.wg_type -e udp.length |
		awk -F'\t' '
			{ n++; type[$1]++ }
			# В поле правила — «№3 = З2 М3 Р»; разные правила считаем без номера.
			$1 == 0 { data++; if ($3 != "") ok++; else bad++; r = $2; sub(/^[^=]*= /, "", r); rules[r]++ }
			$1 == 0 && $2 ~ /М3/ { m3++; if (($4 - 8) % 64 == 0) m3ok++ }
			END {
				printf "  с диссектором obfs: пакетов %d\n", n
				printf "    СМЕНА: %d, ПРИНЯТО: %d, ОТКАЗ: %d, СБРОС: %d\n", type[1], type[2], type[3], type[4]
				printf "    ДАННЫЕ: %d, распаковано в WireGuard: %d, не распаковано: %d\n", data, ok, bad
				printf "    разных правил, которыми упакованы ДАННЫЕ: %d из 18\n", length(rules)
				printf "    ДАННЫЕ с мусором М3: %d, из них длиной, кратной 64: %d\n", m3, m3ok
			}'
	fi
	echo "  итог прокси (выброшенные пакеты — из их статистики при остановке):"
	grep -h "остановлен" "$RUN/server.log" "$RUN/client-a.log" | sed 's/^/    /'
} | tee "$out"
give_back "$CAPTURES"

if [[ ${KEEP:-} == 1 || -n $analyze_only ]]; then
	say "дамп оставлен: $pcap ($(du -h "$pcap" | cut -f1))"
else
	rm -f "$pcap"
fi
say "сводка сохранена в captures/bulk.txt"
