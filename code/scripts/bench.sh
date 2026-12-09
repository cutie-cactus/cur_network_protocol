#!/usr/bin/env bash
# bench.sh — замер накладных расходов обёртки (Р-18): скорость TCP через
# туннель в обе стороны (iperf3) и задержка (ping), режимы baseline и
# obfuscated. Каждый замер скорости — RUNS прогонов, берётся медиана.
# Прокси запускаются без построчного лога (-q), иначе мерили бы запись лога.
# Результат: таблица на экране и в captures/bench.txt.
# Запуск: sudo scripts/bench.sh        (DURATION=10 — секунд на прогон, RUNS=3)
source "$(dirname "$0")/common.sh"
need_root
command -v iperf3 >/dev/null || die "нет iperf3"

DURATION=${DURATION:-10}
RUNS=${RUNS:-3}
out="$CAPTURES/bench.txt"
mkdir -p "$CAPTURES"

# Медиана списка чисел: отсортировать и взять средний элемент.
median() { sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}'; }

# Один прогон iperf3, печатает Мбит/с на стороне получателя. $1 — доп. флаги
# клиента (-R — в обратную сторону: сервер отправляет, клиент принимает).
iperf_once() {
	# iperf_run (common.sh) поднимает сервер iperf3 в nsB и запускает клиента в nsA.
	# -f m — скорость в Мбит/с; из строки «receiver» берём число перед «Mbits/sec».
	iperf_run -t "$DURATION" -f m "$@" | awk '/receiver/ {print $(NF-2)}'
}

bench_one() {
	local mode=$1 up down rtt frag
	"$ROOT/scripts/setup-netns.sh" >/dev/null
	if [[ $mode == baseline ]]; then
		"$ROOT/scripts/up-baseline.sh" >/dev/null
	else
		"$ROOT/scripts/up-obfuscated.sh" -q >/dev/null
	fi

	# Задержка: 20 пингов, среднее из строки «rtt min/avg/max/mdev».
	# Первый пинг включает handshake, поэтому сначала один «прогревочный».
	ns_a ping -c 1 -W 2 "$TUN_B" >/dev/null
	rtt=$(ns_a ping -c 20 -i 0.1 -q "$TUN_B" | awk -F/ '/^rtt/ {print $5}')

	say "$mode: iperf3 TCP, $RUNS x $DURATION с в каждую сторону ..."
	up=$(for _ in $(seq "$RUNS"); do iperf_once; done | median)
	down=$(for _ in $(seq "$RUNS"); do iperf_once -R; done | median)

	# Счётчик ядра «сколько IP-фрагментов создано»: должен быть 0, иначе MTU
	# подобран неверно и пакеты резались бы на части. Фрагментирует тот, кто
	# отправляет большие пакеты: в прогоне клиент→сервер это nsA, в обратном
	# (-R) — nsB. Поэтому берём сумму счётчиков обоих неймспейсов.
	frag=$(for ns in "$NS_A" "$NS_B"; do
		ip netns exec "$ns" nstat -az IpFragCreates
	done | awk '/IpFragCreates/ {sum += $2} END {print sum + 0}')

	rows+="$mode|$up|$down|$rtt|$frag"$'\n'
}

rows="режим|клиент→сервер, Мбит/с|сервер→клиент, Мбит/с|ping avg, мс|IP-фрагментов (обе стороны)"$'\n'
bench_one baseline
bench_one obfuscated
"$ROOT/scripts/teardown.sh" >/dev/null

# column выравнивает таблицу по символам (printf считал бы байты, а русская
# буква в UTF-8 занимает два байта).
{
	echo "Замер: $(date '+%F %T'), iperf3 TCP, медиана $RUNS прогонов по $DURATION с, MTU туннеля $WG_MTU, правило 0 = $RULE0, смена правила каждые $CHANGE_INTERVAL"
	printf '%s' "$rows" | column -t -s '|'
} | tee "$out"
give_back "$CAPTURES"
say "результат сохранён в captures/bench.txt"
