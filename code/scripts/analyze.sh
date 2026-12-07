#!/usr/bin/env bash
# analyze.sh — краткая сводка по дампу с помощью tshark (консольный Wireshark):
# как Wireshark опознал пакеты, какие длины, какие первые байты.
# Те же выводы, что на защите показываются в Wireshark руками, — но цифрами.
# Запуск (root не нужен): scripts/analyze.sh captures/before.pcap
source "$(dirname "$0")/common.sh"
set +o pipefail # head в tally закрывает конвейер раньше — это не ошибка

file=${1:?укажи файл дампа, например captures/before.pcap}
[[ -r $file ]] || die "нет файла $file"

# tshark_user (common.sh) запускает tshark от обычного пользователя, даже если
# этот скрипт вызван из-под sudo (так делают capture-скрипты).
ts() { tshark_user -r "$file" "$@"; }

# Посчитать одинаковые строки и вывести «значение ×количество» по убыванию.
# uniq -c ставит счётчик первым полем; остальное — само значение, в нём может
# быть пробел (протокол «MPEG TS»), поэтому берём всю строку после счётчика.
tally() {
	sort | uniq -c | sort -rn | head -"${1:-10}" |
		awk '{n = $1; sub(/^ *[0-9]+ /, ""); printf "    %-24s x%d\n", $0, n}'
}

say "сводка по $file"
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
echo "  разных значений первых 4 байт: $(ts -Y udp -T fields -e udp.payload | cut -c1-8 | sort -u | wc -l)"

# Первый байт 1..4 сам по себе ещё не WireGuard: детектору нужна и подходящая
# длина, а для типов 3 и 4 — нули в байтах 1..3 (Р-6). У случайных данных
# такой байт встречается в среднем в одном пакете из 64.
echo "  пакетов с первым байтом 1..4 (как тип сообщения WireGuard): $(ts -Y 'udp.payload[0] >= 1 && udp.payload[0] <= 4' | wc -l)"
echo "  из них с нулями в байтах 1..3 (как поле reserved WireGuard): $(ts -Y 'udp.payload[0] >= 1 && udp.payload[0] <= 4 && udp.payload[1:3] == 00:00:00' | wc -l)"

# Признаки на уровне IP (Р-12): метка DSCP 34 (AF41) — ею ядро WireGuard
# помечает пакеты рукопожатия; флаг DF — так шлёт обычный UDP-сокет.
echo "  пакетов с меткой DSCP 34 (байт DS = 0x88): $(ts -Y 'ip.dsfield.dscp == 34' | wc -l)"
echo "  пакетов с флагом DF: $(ts -Y 'ip.flags.df == 1' | wc -l)"

frag=$(ts -Y 'ip.flags.mf == 1 || ip.frag_offset > 0' | wc -l)
echo "  IP-фрагментов: $frag"
