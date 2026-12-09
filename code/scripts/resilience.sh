#!/usr/bin/env bash
# resilience.sh — что происходит с туннелем, когда меняется сеть или
# перезапускается прокси (Р-20, Р-25; SPEC 7.4–7.6). Каждый опыт: чистый стенд, через
# туннель идёт ping (5 раз в секунду, 100 пакетов), на 4-й секунде случается
# событие, в конце считаем потерянные ping.
#
# События:
#   - смена IP клиента: адрес абонента A 10.0.0.1 на «проводе» заменяется на 10.0.0.11, как
#     у ноутбука, который перешёл в другую сеть или к другой вышке LTE;
#   - перезапуск сервера-прокси (он забывает сессии — клиент получает СБРОС и
#     начинает новую) и перезапуск клиента-прокси (новая сессия с первого пакета).
# Каждое событие проверяется дважды: когда ping идёт от клиента и когда ping
# идёт от сервера, а клиент сам ничего не шлёт. Смена IP проверяется и без
# обёртки (baseline), чтобы сравнить с самим WireGuard.
#
# Результат: таблица на экране и в captures/resilience.txt.
# Запуск: sudo scripts/resilience.sh      (~3 минуты)
source "$(dirname "$0")/common.sh"
need_root
[[ -x $BIN ]] || die "нет $BIN — сначала собери прокси: scripts/build.sh"

COUNT=100      # сколько ping в одном опыте
INTERVAL=0.2   # секунд между ping
out="$CAPTURES/resilience.txt"
mkdir -p "$CAPTURES"

# Один опыт. $1 — режим (baseline|obfuscated), $2 — событие (move|server|client),
# $3 — откуда идёт ping (client|server). Печатает число потерянных ping.
run_case() {
	local mode=$1 event=$2 from=$3 ns target lost
	"$ROOT/scripts/setup-netns.sh" >/dev/null
	if [[ $mode == baseline ]]; then
		"$ROOT/scripts/up-baseline.sh" >/dev/null
	else
		"$ROOT/scripts/up-obfuscated.sh" -q >/dev/null
	fi
	# Первый ping проводит рукопожатие WireGuard — его в подсчёт не берём.
	ns_a ping -c 1 -W 2 -q "$TUN_B" >/dev/null

	if [[ $from == client ]]; then
		ns=$NS_A target=$TUN_B
	else
		ns=$NS_B target=$TUN_A
	fi
	ip netns exec "$ns" ping -c "$COUNT" -i "$INTERVAL" -W 1 -q "$target" >"$RUN/resilience-ping.txt" 2>&1 &
	local ping_pid=$!
	sleep 4

	case $event in
	move)
		# Старый адрес убираем, новый назначаем. Маршрут до сети 10.0.0.0/24
		# ядро пересоздаёт само вместе с адресом.
		ns_a ip addr del "$IP_A/24" dev "$VETH_A"
		ns_a ip addr add "$IP_A_ROAM/24" dev "$VETH_A"
		;;
	server)
		kill $(ns_pids "$NS_B" obfs-proxy)
		sleep 0.3
		start_server_proxy ""
		wait_proxy_started "$RUN/server.log" 2
		;;
	client)
		kill $(ns_pids "$NS_A" obfs-proxy)
		sleep 0.3
		start_client_proxy a ""
		wait_proxy_started "$RUN/client-a.log" 2
		;;
	esac

	wait "$ping_pid" || true # ping возвращает ошибку, если были потери, — это не сбой скрипта
	# Строка итога ping: «100 packets transmitted, 99 received, ...».
	lost=$(awk '/transmitted/ {print $1 - $4}' "$RUN/resilience-ping.txt")
	echo "$lost из $COUNT"
}

rows="событие|ping идёт от|без обёртки (baseline)|с обёрткой"$'\n'
add_row() { # $1 — подпись, $2 — событие, $3 — откуда ping, $4 — проверять ли baseline
	local base="—" obf
	say "$1, ping от ${3/client/клиента}"
	[[ $4 == yes ]] && base=$(run_case baseline "$2" "$3")
	obf=$(run_case obfuscated "$2" "$3")
	rows+="$1|${3/client/клиента}|потеряно $base|потеряно $obf"$'\n'
}
add_row "смена IP клиента" move client yes
add_row "смена IP клиента" move server yes
add_row "перезапуск сервер-прокси" server client no
add_row "перезапуск сервер-прокси" server server no
add_row "перезапуск клиент-прокси" client client no
add_row "перезапуск клиент-прокси" client server no
"$ROOT/scripts/teardown.sh" >/dev/null
rm -f "$RUN/resilience-ping.txt"

{
	echo "Устойчивость: $(date '+%F %T'), ping $COUNT пакетов через $INTERVAL с, событие на 4-й секунде"
	# В подписи «server» заменяем на русское слово; column выравнивает таблицу.
	printf '%s' "$rows" | sed 's/|server|/|сервера|/; s/потеряно —/—/' | column -t -s '|'
} | tee "$out"
give_back "$CAPTURES"
say "результат сохранён в captures/resilience.txt"
