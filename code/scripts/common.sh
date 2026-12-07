# common.sh — общие параметры стенда и функции. Не запускается сам,
# подключается из остальных скриптов командой `source`.
#
# Схема стенда (всё на одном компьютере, «машины» — сетевые неймспейсы):
#
#   nsA (клиент)                                   nsB (сервер)
#   wg0 10.100.0.1 ─┐                           ┌─ wg1 10.100.0.2
#                   │ baseline: напрямую        │
#                   │ obfuscated: через прокси  │
#   client-proxy 127.0.0.1:7000                 server-proxy 10.0.0.2:40000
#            vethA 10.0.0.1/24 ════════════════ vethB 10.0.0.2/24
#                         ↑ здесь снимаем дамп (tcpdump на vethA)

set -euo pipefail # падать на любой ошибке, на неизвестной переменной, на ошибке в конвейере

# Каталоги: корень репозитория определяем от расположения самого скрипта,
# чтобы скрипты работали из любого текущего каталога.
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
RUN="$ROOT/run"           # ключи, логи прокси — рабочие файлы стенда
CAPTURES="$ROOT/captures" # дампы и результаты замеров
BIN="$ROOT/obfs-proxy"    # собранный прокси (go build -o obfs-proxy .)

# Неймспейсы и veth-пара — «две машины и провод между ними».
NS_A=nsA
NS_B=nsB
VETH_A=vethA
VETH_B=vethB
IP_A=10.0.0.1
IP_B=10.0.0.2

# WireGuard.
WG_A=wg0
WG_B=wg1
TUN_A=10.100.0.1
TUN_B=10.100.0.2
WG_PORT_A=51821 # фиксированный порт клиента — чтобы дамп был предсказуемым
WG_PORT_B=51820 # стандартный порт WireGuard
# MTU туннеля одинаковый в обоих режимах, чтобы замер iperf3 сравнивал
# только влияние прокси (Р-10). Предел 1500-20-8-32-49-Jmax = 1328 при Jmax=63
# (расчёт в SPEC.md, раздел «Размеры пакетов и MTU»). 1328 кратно 16, поэтому самый
# большой пакет с обёрткой занимает ровно 1500 байт и округлять ничего не надо.
WG_MTU=1328

# obfs-proxy.
CLIENT_LISTEN=127.0.0.1:7000 # сюда смотрит endpoint wg0 в режиме obfuscated
SERVER_PORT=40000            # порт сервера-прокси «на проводе»
CLIENT_BIND_PORT=40001       # фиксированный исходящий порт клиента-прокси
IP_A_ROAM=10.0.0.3           # второй адрес клиента — для опыта со сменой IP (resilience.sh)
# Порты 7000–7009 Wireshark по умолчанию разбирает как AFS (RX), поэтому
# «на провод» выбраны 40000/40001: для них у Wireshark нет диссектора и
# пакеты показываются как просто UDP / Data (Р-11).
# Диапазон длины добивки, байт (Р-7). 0..63 — это 64 варианта: число вариантов
# кратно 16, поэтому остаток длины пакета от деления на 16 равномерен.
JMIN=0
JMAX=63
# Ключ обёртки (PSK) не хранится в репозитории: стенд генерирует случайный
# в run/keys/obfs.psk (Р-9). Свой можно задать переменной OBFS_PSK, но sudo
# по умолчанию очищает окружение (env_reset), поэтому переменную надо писать
# ПОСЛЕ слова sudo:   sudo OBFS_PSK="$(wg genpsk)" scripts/up-obfuscated.sh

# ---- функции ----

# Запуск команды внутри неймспейса клиента / сервера.
ns_a() { ip netns exec "$NS_A" "$@"; }
ns_b() { ip netns exec "$NS_B" "$@"; }

say() { printf '\033[1;34m==>\033[0m %s\n' "$*"; } # заметная строка-заголовок
die() {
	printf '\033[1;31mошибка:\033[0m %s\n' "$*" >&2
	exit 1
}

need_root() {
	[[ $EUID -eq 0 ]] || die "нужны права root, запусти так: sudo $0"
}

need_netns() {
	ip netns list | grep -qw "$NS_A" || die "стенд не создан, сначала: sudo scripts/setup-netns.sh"
}

# tshark разбирает чужие данные, и запускать его под root не стоит. Если скрипт
# запущен через sudo, разбор дампа отдаём пользователю, который вызвал sudo
# (его имя — в переменной SUDO_USER). 2>/dev/null — служебные сообщения tshark
# в сводках не нужны.
tshark_user() {
	if [[ $EUID -eq 0 && -n ${SUDO_USER:-} ]]; then
		sudo -u "$SUDO_USER" tshark "$@" 2>/dev/null
	else
		tshark "$@" 2>/dev/null
	fi
}

# Файлы, созданные под sudo, отдаём обычному пользователю, иначе их
# потом не удалить и не переписать без sudo.
give_back() {
	if [[ -n ${SUDO_USER:-} ]]; then
		chown -R "$SUDO_USER:$(id -gn "$SUDO_USER")" "$@"
	fi
}

# Ключи: пара WireGuard на каждую сторону и общий ключ обёртки. Создаются
# один раз и потом переиспользуются — так ключи между запусками не меняются.
ensure_keys() {
	mkdir -p "$RUN/keys"
	chmod 700 "$RUN/keys"
	local side
	for side in a b; do
		if [[ ! -s $RUN/keys/$side.key ]]; then
			# umask 077 в подоболочке (скобки): файл ключа сразу создаётся с
			# правами «только владельцу», а umask самого скрипта не меняется.
			(umask 077 && wg genkey >"$RUN/keys/$side.key")
			wg pubkey <"$RUN/keys/$side.key" >"$RUN/keys/$side.pub"
		fi
	done
	# wg genpsk — 32 случайных байта в base64, ровно такой ключ ждёт obfs-proxy.
	if [[ ! -s $RUN/keys/obfs.psk ]]; then
		(umask 077 && wg genpsk >"$RUN/keys/obfs.psk")
	fi
	give_back "$RUN"
}

# Ключ обёртки: из переменной OBFS_PSK, если задана, иначе из файла стенда.
obfs_psk() {
	if [[ -n ${OBFS_PSK:-} ]]; then
		echo "$OBFS_PSK"
	else
		cat "$RUN/keys/obfs.psk"
	fi
}

# Закрыть порты WireGuard снаружи на ОБЕИХ сторонах (Р-14). В режиме obfuscated
# WireGuard общается только со своим прокси через lo: к wg1 (51820) ходит
# сервер-прокси, к wg0 (51821) — клиент-прокси. С «провода» (veth) эти порты
# никому не нужны, а открытыми их видел бы сканер. reject отвечает ICMP «порт
# недоступен» — так же, как отвечает любой закрытый порт.
# Правило привязано к входящему интерфейсу (iifname veth…), поэтому пакеты
# прокси, приходящие через lo, под него не попадают.
close_wg_ports() {
	if ! command -v nft >/dev/null; then
		say "nft не найден — порты $WG_PORT_B и $WG_PORT_A останутся доступны снаружи (не критично для демонстрации)"
		return 0
	fi
	close_one_port "$NS_B" "$VETH_B" "$WG_PORT_B"
	close_one_port "$NS_A" "$VETH_A" "$WG_PORT_A"
}

# $1 — неймспейс, $2 — интерфейс «провода» в нём, $3 — порт WireGuard.
close_one_port() {
	ip netns exec "$1" nft -f - <<-EOF
		table inet obfs_stand {
			chain input {
				type filter hook input priority 0; policy accept;
				iifname "$2" udp dport $3 reject
			}
		}
	EOF
}

# Снять правила (перед baseline: там WireGuard работает напрямую через veth).
open_wg_ports() {
	command -v nft >/dev/null || return 0
	ns_a nft delete table inet obfs_stand 2>/dev/null || true
	ns_b nft delete table inet obfs_stand 2>/dev/null || true
}

# PID процессов в неймспейсе $1. Если заданы имена программ ($2...) — только
# процессы с такими именами, иначе все.
ns_pids() {
	local ns=$1 pid
	shift
	ip netns list | grep -qw "$ns" || return 0
	# `ip netns pids` — все процессы, работающие в этом неймспейсе.
	for pid in $(ip netns pids "$ns"); do
		if [[ $# -eq 0 ]] || [[ " $* " == *" $(ps -o comm= -p "$pid") "* ]]; then
			echo "$pid"
		fi
	done
}

# Остановить процессы в обоих неймспейсах (аргументы — как у ns_pids) и
# подождать до 2 с, пока они корректно завершатся (прокси пишет статистику).
stop_ns_procs() {
	local pids
	pids=$(ns_pids "$NS_A" "$@"; ns_pids "$NS_B" "$@")
	[[ -n $pids ]] || return 0
	kill $pids 2>/dev/null || true
	for _ in $(seq 20); do
		[[ -z $(ns_pids "$NS_A" "$@"; ns_pids "$NS_B" "$@") ]] && return 0
		sleep 0.1
	done
}

# Остановить прокси и iperf3 и удалить интерфейсы WireGuard. После этого
# можно поднимать любой режим заново. tcpdump НЕ трогаем: живой захват в
# Wireshark (wireshark-live.sh) переживает переключение baseline ↔ obfuscated.
down_tunnel() {
	stop_ns_procs obfs-proxy iperf3
	if ip netns list | grep -qw "$NS_A"; then
		ns_a ip link del "$WG_A" 2>/dev/null || true
		ns_b ip link del "$WG_B" 2>/dev/null || true
		open_wg_ports
	fi
}

# Поднять WireGuard на обеих сторонах. $1 — endpoint для wg0 (куда клиент
# шлёт пакеты WireGuard): напрямую на сервер или на локальный клиент-прокси.
up_wireguard() {
	local endpoint=$1
	ensure_keys

	# Клиент: интерфейс wg0 в nsA. Создаём интерфейс прямо внутри
	# неймспейса — тогда и UDP-сокет WireGuard живёт в nsA.
	ns_a ip link add "$WG_A" type wireguard
	# private-key — свой закрытый ключ; peer — открытый ключ сервера;
	# allowed-ips — какие адреса внутри туннеля принадлежат этому пиру;
	# endpoint — куда слать зашифрованные UDP-пакеты.
	ns_a wg set "$WG_A" \
		private-key "$RUN/keys/a.key" \
		listen-port "$WG_PORT_A" \
		peer "$(cat "$RUN/keys/b.pub")" \
		allowed-ips "$TUN_B/32" \
		endpoint "$endpoint"
	ns_a ip addr add "$TUN_A/24" dev "$WG_A"
	ns_a ip link set "$WG_A" mtu "$WG_MTU" up

	# Сервер: wg1 в nsB. Endpoint клиента не задаём — WireGuard сам узнает
	# его из первого пришедшего handshake (в режиме obfuscated это будет
	# адрес сервера-прокси на 127.0.0.1).
	ns_b ip link add "$WG_B" type wireguard
	ns_b wg set "$WG_B" \
		private-key "$RUN/keys/b.key" \
		listen-port "$WG_PORT_B" \
		peer "$(cat "$RUN/keys/a.pub")" \
		allowed-ips "$TUN_A/32"
	ns_b ip addr add "$TUN_B/24" dev "$WG_B"
	ns_b ip link set "$WG_B" mtu "$WG_MTU" up
}

# Запуск прокси. Вынесено в функции, потому что прокси запускают два скрипта:
# up-obfuscated.sh (подъём режима) и resilience.sh (перезапуск посреди работы).
# $1 — «-v» (строка лога на каждый пакет) или пустая строка.
# Ключ берётся из переменной окружения OBFS_PSK: её выставляет вызывающий
# скрипт, а не флаг командной строки — аргументы видны всем в `ps` (Р-9).
# nohup + & — процесс продолжит работать после выхода из скрипта;
# </dev/null — не держать терминал; лог дописывается в файл (>>).
start_server_proxy() {
	nohup ip netns exec "$NS_B" "$BIN" -mode server \
		-listen "$IP_B:$SERVER_PORT" \
		-upstream "127.0.0.1:$WG_PORT_B" \
		-jmin "$JMIN" -jmax "$JMAX" $1 \
		>>"$RUN/server.log" 2>&1 </dev/null &
}

# -bind задаёт только порт (Р-11), без IP: тогда адрес отправителя ядро выбирает
# при каждой отправке, и клиент-прокси переживает смену IP машины (Р-20).
start_client_proxy() {
	nohup ip netns exec "$NS_A" "$BIN" -mode client \
		-listen "$CLIENT_LISTEN" \
		-upstream "$IP_B:$SERVER_PORT" \
		-bind ":$CLIENT_BIND_PORT" \
		-jmin "$JMIN" -jmax "$JMAX" $1 \
		>>"$RUN/client.log" 2>&1 </dev/null &
}

# Дождаться, пока прокси напишет в лог $1 строку «старт» в $2-й раз (после
# перезапуска в логе уже есть первая такая строка). Если не дождались —
# показать лог и выйти.
wait_proxy_started() {
	local log=$1 count=${2:-1}
	for _ in $(seq 30); do
		[[ $(grep -c "старт" "$log" 2>/dev/null) -ge $count ]] && return 0
		sleep 0.1
	done
	die "прокси не запустился, лог $log: $(cat "$log")"
}

# Один прогон iperf3 через туннель: сервер в nsB, клиент в nsA. Аргументы
# функции передаются клиенту iperf3 (-t секунды, -R — обратное направление:
# сервер отправляет, клиент принимает, -b — ограничить скорость). Вывод — вывод
# клиента iperf3.
iperf_run() {
	# -1 — сервер обслуживает один тест и выходит.
	ip netns exec "$NS_B" iperf3 -s -1 -B "$TUN_B" >/dev/null 2>&1 &
	# Ждём, пока сервер реально начнёт слушать порт 5201, а не «на глаз».
	for _ in $(seq 50); do
		[[ -n $(ns_b ss -ltnH "sport = :5201") ]] && break
		sleep 0.1
	done
	ns_a iperf3 -c "$TUN_B" "$@"
}

# Запустить tcpdump на vethA в nsA с записью в файл $1 и дождаться,
# пока он реально начнёт слушать (иначе первые пакеты не попадут в дамп).
# Остальные аргументы ($2...) передаются tcpdump как есть — например,
# «-B 65536» (буфер ядра побольше) или фильтр.
# Пакеты пишутся целиком (Р-15): на обрезанных Wireshark путает часть
# пакетов с DTLS — ему не с чем сверить поле длины.
start_capture() {
	local file=$1
	shift
	mkdir -p "$CAPTURES"
	rm -f "$file"
	# Лог обнуляем ЗДЕСЬ, до запуска: иначе цикл ниже мог бы найти «listening on»
	# в логе прошлого запуска раньше, чем новый tcpdump его перезапишет.
	: >"$RUN/tcpdump.log"
	# -i vethA — интерфейс «провода»; -n — без DNS; -U — писать каждый пакет
	# сразу; --immediate-mode — отдавать пакеты без накопления в буфере ядра
	# (иначе последние ~1 с трафика теряются при остановке); -Z root — не
	# сбрасывать права (иначе tcpdump не сможет писать в наш каталог).
	# Запускаем напрямую через ip netns exec, а не через функцию ns_a: тогда
	# $! — это PID самого tcpdump (ip netns exec подменяет себя командой).
	ip netns exec "$NS_A" tcpdump -i "$VETH_A" -n -U --immediate-mode -Z root -w "$file" "$@" 2>"$RUN/tcpdump.log" &
	TCPDUMP_PID=$!
	for _ in $(seq 50); do
		grep -q "listening on" "$RUN/tcpdump.log" 2>/dev/null && return 0
		sleep 0.1
	done
	die "tcpdump не запустился: $(cat "$RUN/tcpdump.log")"
}

stop_capture() {
	sleep 1 # дать долететь последним ответам
	# SIGTERM: tcpdump дописывает файл и печатает статистику. (SIGINT не годится:
	# фоновые процессы скрипта по правилам bash его игнорируют.)
	kill "$TCPDUMP_PID"
	wait "$TCPDUMP_PID" 2>/dev/null || true
	grep -E "captured|dropped" "$RUN/tcpdump.log" || true
}

# Полный цикл записи дампа: чистый стенд → нужный режим → tcpdump → ping → стоп.
# Стенд пересоздаётся каждый раз, чтобы в дамп гарантированно попал handshake:
# WireGuard делает его только на первом пакете и потом раз в ~2 минуты.
# $1 — скрипт режима (up-baseline.sh / up-obfuscated.sh), $2 — файл дампа.
run_capture() {
	local up_script=$1 file=$2
	local count=${PING_COUNT:-6}
	"$ROOT/scripts/setup-netns.sh"
	"$ROOT/scripts/$up_script"
	say "пишу дамп: tcpdump на $VETH_A -> $file"
	start_capture "$file"
	# Если ping упадёт (set -e завершит скрипт), trap всё равно остановит tcpdump.
	trap 'kill "$TCPDUMP_PID" 2>/dev/null || true' EXIT
	say "ping $TUN_B через туннель, $count пакетов"
	ns_a ping -c "$count" -i 0.5 "$TUN_B"
	stop_capture
	trap - EXIT
	give_back "$CAPTURES"
}
