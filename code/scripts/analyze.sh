#!/usr/bin/env bash
# analyze.sh — сводка по дампу тремя взглядами:
#   1) как его видит Wireshark без нашего диссектора — так же видит DPI, который
#      ищет WireGuard: опознан ли WireGuard, какие длины, какие первые байты;
#   2) с диссектором wireshark/obfs.lua, но без ключей — так видит тот, кто знает
#      протокол obfs: типы сообщений, сессии, фазы; правил и содержимого не видно;
#   3) с журналом ключей (captures/after-keylog.txt рядом с дампом) — смены
#      правил, правило каждого пакета ДАННЫЕ, что внутри.
# Root не нужен. Запуск: scripts/analyze.sh captures/after.pcap
source "$(dirname "$0")/common.sh"
set +o pipefail # head в tally закрывает конвейер раньше — это не ошибка

file=${1:?укажи файл дампа, например captures/before.pcap}
[[ -r $file ]] || die "нет файла $file"
# Без диссектора — явно выключаем obfs: если он установлен в папку личных
# плагинов Wireshark, то загружается сам, и без выключения «взгляд DPI» показал бы OBFS.
ts() { tshark_plain -r "$file" "$@"; }
# С диссектором obfs и журналом ключей, если он лежит рядом с дампом
# (after.pcap → after-keylog.txt) или задан переменной OBFS_KEYLOG.
keylog=${OBFS_KEYLOG:-${file%.pcap}-keylog.txt}
tso() { tshark_user -X lua_script:"$LUA" -o "obfs.keylog:$keylog" -r "$file" "$@"; }

# Посчитать одинаковые строки и вывести самые частые: «значение xN».
tally() {
	sort | uniq -c | sort -rn | head -"${1:-10}" |
		awk '{n = $1; sub(/^ *[0-9]+ /, ""); printf "    %-34s x%d\n", $0, n}'
}

say "сводка по $file — взгляд без диссектора obfs (так видит DPI)"
echo "  всего кадров: $(ts | wc -l), из них UDP: $(ts -Y udp | wc -l)"
echo "  как Wireshark опознал протокол (колонка Protocol):"
ts -T fields -e _ws.col.protocol | tally
wg_count=$(ts -Y wg | wc -l)
if ((wg_count > 0)); then
	echo "  сообщения WireGuard по типам (1=Initiation 2=Response 3=Cookie 4=Data):"
	ts -Y wg -T fields -e wg.type | tally
else
	echo "  сообщений WireGuard не найдено"
fi
echo "  длины UDP-нагрузки, байт (топ-10):"
ts -Y udp -T fields -e udp.length | awk '{print $1 - 8}' | tally 10
echo "  разных длин UDP-нагрузки: $(ts -Y udp -T fields -e udp.length | sort -u | wc -l)"
echo "  первые 4 байта UDP-нагрузки (топ-5):"
ts -Y udp -T fields -e udp.payload | cut -c1-8 | tally 5
echo "  пакетов с первым байтом 1..4 (как тип сообщения WireGuard): $(ts -Y 'udp.payload[0] >= 1 && udp.payload[0] <= 4' | wc -l)"
echo "  из них с нулями в байтах 1..3 (как поле reserved WireGuard): $(ts -Y 'udp.payload[0] >= 1 && udp.payload[0] <= 4 && udp.payload[1:3] == 00:00:00' | wc -l)"
echo "  пакетов с меткой DSCP 34 (байт DS = 0x88): $(ts -Y 'ip.dsfield.dscp == 34' | wc -l)"
echo "  пакетов с флагом DF: $(ts -Y 'ip.flags.df == 1' | wc -l)"
echo "  IP-фрагментов: $(ts -Y 'ip.flags.mf == 1 || ip.frag_offset > 0' | wc -l)"

# Диссектор без журнала ключей — так видит тот, кто знает протокол obfs, но не
# знает ключей: заголовки видны, правила и содержимое — нет.
tsn() { tshark_user -X lua_script:"$LUA" -o "obfs.keylog:" -r "$file" "$@"; }
obfs_count=$(tsn -Y obfs | wc -l)
if ((obfs_count == 0)); then
	# Wireshark не запускает скрипты Lua от root. Под sudo tshark_user запускает
	# tshark от имени пользователя, а под настоящим root (без sudo) — нет.
	[[ $EUID -eq 0 && -z ${SUDO_USER:-} ]] &&
		say "пакетов obfs не найдено: от root Wireshark не запускает диссектор Lua — повтори analyze.sh от обычного пользователя"
	exit 0
fi
say "взгляд с диссектором obfs, но без ключей (знает протокол, не знает ключей)"
echo "  пакетов obfs: $obfs_count"
echo "  по типам:"
tsn -Y obfs -T fields -e obfs.type |
	awk '{split("ДАННЫЕ СМЕНА ПРИНЯТО ОТКАЗ СБРОС", n, " "); print n[$1 + 1]}' | tally
echo "  сессии (номер сессии и адрес клиента):"
tsn -Y 'obfs && udp.dstport == '"$SERVER_PORT" -T fields -e obfs.session -e ip.src | tr '\t' ' ' | tally
echo "  ДАННЫЕ по фазе правила (0 — чётный номер, 1 — нечётный):"
tsn -Y 'obfs.type == 0' -T fields -e obfs.phase | awk '{print "фаза " $1}' | tally
echo "  ДАННЫЕ, у которых без ключей видно правило или содержимое: $(tsn -Y 'obfs.used_rule || obfs.body' | wc -l) — под шифром каждый пакет (Р-37)"

[[ -r $keylog ]] || exit 0
say "взгляд с журналом ключей $keylog"
echo "  смены правил (кадр, тип, сессия, номер пакета, правило):"
tso -Y 'obfs.type >= 1 && obfs.type <= 3' -T fields -e frame.number -e _ws.col.info |
	awk -F'\t' '{printf "    %4s  %s\n", $1, $2}'
data=$(tso -Y 'obfs.type == 0' | wc -l)
decoded=$(tso -Y 'obfs.wg_type' | wc -l)
echo "  пакетов ДАННЫЕ: $data, распаковано в WireGuard: $decoded"
echo "  что внутри ДАННЫХ:"
tso -Y obfs.wg_type -T fields -e obfs.wg_type |
	awk '{split("Handshake_Initiation Handshake_Response Cookie_Reply Transport_Data", n, " "); print n[$1]}' | tr _ ' ' | tally
echo "  правила, которыми упакованы ДАННЫЕ (сессия, правило):"
tso -Y obfs.used_rule -T fields -e obfs.session -e obfs.used_rule | tr '\t' ' ' | tally
