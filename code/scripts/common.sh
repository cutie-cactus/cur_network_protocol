# common.sh — общие параметры стенда и функции. Не запускается сам,
# подключается из остальных скриптов командой `source`.
#
# Схема стенда (всё на одном компьютере, «машины» — сетевые неймспейсы, Р-30):
#
#   nsA (абонент A)              nsB (сервер)                     nsC (абонент C)
#   wg0 10.100.0.1               wg1 10.100.0.2                   wg2 10.100.0.3
#   client-proxy 127.0.0.1:7000  server-proxy 10.0.0.2:40000      client-proxy 127.0.0.1:7000
#   vethA 10.0.0.1 ═════ vethBA ─┐                          ┌─ vethBC ═════ vethC 10.0.0.3
#                                └──── br0 10.0.0.2 ────────┘
#                                       ↑ здесь снимаем дамп (tcpdump на br0 в nsB)

set -euo pipefail # падать на любой ошибке, на неизвестной переменной, на ошибке в конвейере

# Каталоги: корень репозитория определяем от расположения самого скрипта,
# чтобы скрипты работали из любого текущего каталога.
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
RUN="$ROOT/run"           # ключи, конфиги, логи прокси — рабочие файлы стенда
CAPTURES="$ROOT/captures" # дампы и результаты замеров
BIN="$ROOT/obfs-proxy"    # собранный прокси (scripts/build.sh)
LUA="$ROOT/wireshark/obfs.lua" # диссектор протокола obfs для Wireshark (Р-29)

# Неймспейсы и провода. Сервер — «коммутатор» br0, к нему два кабеля veth.
NS_A=nsA
NS_B=nsB
NS_C=nsC
VETH_A=vethA   # конец кабеля в nsA
VETH_BA=vethBA # другой его конец, в nsB
VETH_C=vethC
VETH_BC=vethBC
BR=br0
IP_A=10.0.0.1
IP_B=10.0.0.2
IP_C=10.0.0.3
IP_A_ROAM=10.0.0.11 # второй адрес абонента A — для опыта со сменой IP (resilience.sh)

# WireGuard.
WG_A=wg0
WG_B=wg1
WG_C=wg2
TUN_A=10.100.0.1
TUN_B=10.100.0.2
TUN_C=10.100.0.3
WG_PORT_CLIENT=51821 # фиксированный порт WireGuard клиентов — чтобы дамп был предсказуемым
WG_PORT_B=51820      # стандартный порт WireGuard
# MTU туннеля одинаковый в обоих режимах, чтобы замер iperf3 сравнивал только
# влияние прокси (Р-10). Предел 1500 − 20 − 8 − 113 − 32 = 1327 (SPEC, раздел 9):
# самый большой пакет под шифром с самым длинным мусором занимает ровно 1500 байт.
WG_MTU=1327

# obfs-proxy.
CLIENT_LISTEN=127.0.0.1:7000 # сюда смотрит endpoint WireGuard клиента в режиме obfuscated
SERVER_PORT=40000            # порт сервера-прокси «на проводе»
CLIENT_BIND_PORT=40001       # фиксированный исходящий порт клиентов-прокси
# Порты 7000–7009 Wireshark по умолчанию разбирает как AFS (RX), поэтому
# «на провод» выбраны 40000/40001 (Р-11).
RULE0="range random"  # правило 0: одинаковое у сервера и клиентов (SPEC, раздел 3)
CHANGE_INTERVAL=60s   # как часто клиент меняет правило

# Абоненты по букве: a или c.
declare -A CL_NS=([a]=$NS_A [c]=$NS_C)
declare -A CL_VETH=([a]=$VETH_A [c]=$VETH_C)
declare -A CL_IP=([a]=$IP_A [c]=$IP_C)
declare -A CL_WG=([a]=$WG_A [c]=$WG_C)
declare -A CL_TUN=([a]=$TUN_A [c]=$TUN_C)

# ---- функции ----

# Запуск команды внутри неймспейса.
ns_a() { ip netns exec "$NS_A" "$@"; }
ns_b() { ip netns exec "$NS_B" "$@"; }
ns_c() { ip netns exec "$NS_C" "$@"; }

say() { printf '\033[1;34m==>\033[0m %s\n' "$*"; } # заметная строка-заголовок
die() {
	printf '\033[1;31mошибка:\033[0m %s\n' "$*" >&2
	exit 1
}

need_root() {
	[[ $EUID -eq 0 ]] || die "нужны права root, запусти так: sudo $0"
}

need_netns() {
	local ns
	for ns in "$NS_A" "$NS_B" "$NS_C"; do
		ip netns list | grep -qw "$ns" || die "стенд не создан, сначала: sudo scripts/setup-netns.sh"
	done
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

# tshark без диссектора obfs — «взгляд DPI». Диссектор загружаем и тут же
# выключаем: так ключ --disable-protocol работает и там, где диссектор не
# установлен в плагины (иначе tshark не знает протокола obfs и падает). Под
# root без sudo Wireshark скрипты Lua не грузит вовсе — выключать нечего.
tshark_plain() {
	if [[ $EUID -eq 0 && -z ${SUDO_USER:-} ]]; then
		tshark_user "$@"
	else
		tshark_user -X lua_script:"$LUA" --disable-protocol obfs "$@"
	fi
}

# Файлы, созданные под sudo, отдаём обычному пользователю, иначе их
# потом не удалить и не переписать без sudo.
give_back() {
	if [[ -n ${SUDO_USER:-} ]]; then
		chown -R "$SUDO_USER:$(id -gn "$SUDO_USER")" "$@"
	fi
}

# Ключи: пара WireGuard на каждую машину и PresharedKey на каждую пару
# «абонент — сервер». Из PresharedKey прокси выводят ключи обёртки (Р-26).
# Создаются один раз и потом переиспользуются.
ensure_keys() {
	mkdir -p "$RUN/keys"
	chmod 700 "$RUN/keys"
	local side
	for side in a b c; do
		if [[ ! -s $RUN/keys/$side.key ]]; then
			# umask 077 в подоболочке: файл ключа сразу создаётся с правами
			# «только владельцу», а umask самого скрипта не меняется.
			(umask 077 && wg genkey >"$RUN/keys/$side.key")
			wg pubkey <"$RUN/keys/$side.key" >"$RUN/keys/$side.pub"
		fi
	done
	for side in a c; do
		# wg genpsk — 32 случайных байта в base64.
		[[ -s $RUN/keys/psk-$side ]] || (umask 077 && wg genpsk >"$RUN/keys/psk-$side")
	done
	give_back "$RUN"
}

# Конфигурация WireGuard в файлах формата wg(8) — её применяет `wg setconf`
# (это не wg-quick: адреса и MTU по-прежнему ставит ip). Из этих же файлов
# прокси берут абонентов и ключи (Р-26).
# $1 — куда смотрят клиенты: direct (прямо на сервер) или proxy (на свой
# клиент-прокси); $2 — какие абоненты есть у сервера (по умолчанию «a c»).
write_wg_confs() {
	local mode=$1 peers=${2:-a c} endpoint side
	if [[ $mode == proxy ]]; then
		endpoint=$CLIENT_LISTEN
	else
		endpoint=$IP_B:$WG_PORT_B
	fi
	(
		umask 077 # в файлах закрытые ключи
		{
			echo "# $WG_B — сервер. Создан scripts/common.sh, применяется: wg setconf $WG_B wg1.conf"
			echo "# Сервер-прокси считает абонентами пиров с PresharedKey."
			echo "[Interface]"
			echo "PrivateKey = $(cat "$RUN/keys/b.key")"
			echo "ListenPort = $WG_PORT_B"
			for side in $peers; do
				echo
				echo "# абонент ${side^^}"
				echo "[Peer]"
				echo "PublicKey = $(cat "$RUN/keys/$side.pub")"
				echo "PresharedKey = $(cat "$RUN/keys/psk-$side")"
				echo "AllowedIPs = ${CL_TUN[$side]}/32"
			done
		} >"$RUN/$WG_B.conf"
		for side in a c; do
			{
				echo "# ${CL_WG[$side]} — абонент ${side^^}. Создан scripts/common.sh."
				echo "# Клиент-прокси берёт PresharedKey пира, чей Endpoint — его адрес listen."
				echo "[Interface]"
				echo "PrivateKey = $(cat "$RUN/keys/$side.key")"
				echo "ListenPort = $WG_PORT_CLIENT"
				echo
				echo "[Peer]"
				echo "PublicKey = $(cat "$RUN/keys/b.pub")"
				echo "PresharedKey = $(cat "$RUN/keys/psk-$side")"
				echo "AllowedIPs = $TUN_B/32"
				echo "Endpoint = $endpoint"
			} >"$RUN/${CL_WG[$side]}.conf"
		done
	)
	give_back "$RUN"
}

# Поднять WireGuard: сервер и абонентов. $1 — direct или proxy (как у
# write_wg_confs), $2 — каких абонентов поднять (по умолчанию «a c»).
up_wireguard() {
	local mode=$1 clients=${2:-a c} side
	ensure_keys
	write_wg_confs "$mode" "$clients"
	# Сервер: интерфейс создаём прямо в неймспейсе — тогда и UDP-сокет
	# WireGuard живёт там. Endpoint абонентов не задаём: WireGuard сам узнает
	# их из первого handshake (с обёрткой это будут сокеты сессий сервера-прокси).
	ns_b ip link add "$WG_B" type wireguard
	ns_b wg setconf "$WG_B" "$RUN/$WG_B.conf"
	ns_b ip addr add "$TUN_B/24" dev "$WG_B"
	ns_b ip link set "$WG_B" mtu "$WG_MTU" up
	for side in $clients; do
		up_client_wg "$side"
	done
}

# WireGuard одного абонента ($1 — a или c).
up_client_wg() {
	local ns=${CL_NS[$1]} wg=${CL_WG[$1]}
	ip netns exec "$ns" ip link add "$wg" type wireguard
	ip netns exec "$ns" wg setconf "$wg" "$RUN/$wg.conf"
	ip netns exec "$ns" ip addr add "${CL_TUN[$1]}/24" dev "$wg"
	ip netns exec "$ns" ip link set "$wg" mtu "$WG_MTU" up
}

# Конфиги прокси: что известно заранее (Р-28). Ключей в них нет — ключи в
# конфигурации WireGuard.
write_proxy_confs() {
	cat >"$RUN/server.conf" <<-EOF
		# Сервер-прокси. Создан scripts/common.sh.
		mode = server
		listen = $IP_B:$SERVER_PORT
		# Абоненты — пиры с PresharedKey; адрес WireGuard — 127.0.0.1:ListenPort оттуда же.
		wireguard-config = $WG_B.conf
		rule0 = $RULE0
		# allow = const range mask fixed random align reverse   (по умолчанию разрешено всё)
		# Журнал ключей для Wireshark (как SSLKEYLOGFILE): только для стенда и показа.
		keylog = keylog.txt
		# session-timeout = 180s
	EOF
	local side
	for side in a c; do
		cat >"$RUN/client-$side.conf" <<-EOF
			# Клиент-прокси абонента ${side^^}. Создан scripts/common.sh.
			mode = client
			listen = $CLIENT_LISTEN
			server = $IP_B:$SERVER_PORT
			bind = :$CLIENT_BIND_PORT
			wireguard-config = ${CL_WG[$side]}.conf
			rule0 = $RULE0
			change-interval = $CHANGE_INTERVAL
		EOF
	done
	give_back "$RUN"
}

# Закрыть порты WireGuard снаружи на всех машинах (Р-14). С обёрткой WireGuard
# общается только со своим прокси через lo, а открытые порты видел бы сканер.
# reject отвечает ICMP «порт недоступен» — как любой закрытый порт. Правило
# привязано к входящему интерфейсу, поэтому пакеты прокси через lo под него
# не попадают.
close_wg_ports() {
	if ! command -v nft >/dev/null; then
		say "nft не найден — порты WireGuard останутся доступны снаружи (не критично для демонстрации)"
		return 0
	fi
	close_one_port "$NS_B" "$BR" "$WG_PORT_B"
	close_one_port "$NS_A" "$VETH_A" "$WG_PORT_CLIENT"
	close_one_port "$NS_C" "$VETH_C" "$WG_PORT_CLIENT"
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

# Снять правила (перед baseline: там WireGuard работает напрямую).
open_wg_ports() {
	command -v nft >/dev/null || return 0
	local ns
	for ns in "$NS_A" "$NS_B" "$NS_C"; do
		ip netns exec "$ns" nft delete table inet obfs_stand 2>/dev/null || true
	done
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

all_ns_pids() { ns_pids "$NS_A" "$@"; ns_pids "$NS_B" "$@"; ns_pids "$NS_C" "$@"; }

# Остановить процессы во всех неймспейсах (аргументы — как у ns_pids) и
# подождать до 2 с, пока они корректно завершатся (прокси пишет статистику).
stop_ns_procs() {
	local pids
	pids=$(all_ns_pids "$@")
	[[ -n $pids ]] || return 0
	kill $pids 2>/dev/null || true
	for _ in $(seq 20); do
		[[ -z $(all_ns_pids "$@") ]] && return 0
		sleep 0.1
	done
}

# Остановить прокси и iperf3 и удалить интерфейсы WireGuard. После этого
# можно поднимать любой режим заново. tcpdump НЕ трогаем: живой захват в
# Wireshark (wireshark-live.sh) переживает переключение baseline ↔ obfuscated.
down_tunnel() {
	stop_ns_procs obfs-proxy iperf3
	if ip netns list | grep -qw "$NS_B"; then
		ns_a ip link del "$WG_A" 2>/dev/null || true
		ns_b ip link del "$WG_B" 2>/dev/null || true
		ns_c ip link del "$WG_C" 2>/dev/null || true
		open_wg_ports
	fi
}

# Запуск прокси. $1 у сервера и $2 у клиента — «-v» (строка лога на каждый
# пакет) или пустая строка. nohup + & — процесс продолжит работать после выхода
# из скрипта; </dev/null — не держать терминал; лог дописывается в файл (>>).
start_server_proxy() {
	nohup ip netns exec "$NS_B" "$BIN" -config "$RUN/server.conf" ${1:-} \
		>>"$RUN/server.log" 2>&1 </dev/null &
}

# $1 — a или c.
start_client_proxy() {
	nohup ip netns exec "${CL_NS[$1]}" "$BIN" -config "$RUN/client-$1.conf" ${2:-} \
		>>"$RUN/client-$1.log" 2>&1 </dev/null &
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

# Команда клиенту-прокси абонента $1 (a или c): сменить правило сейчас.
change_rule() {
	local pid
	pid=$(ns_pids "${CL_NS[$1]}" obfs-proxy)
	[[ -n $pid ]] || die "клиент-прокси абонента ${1^^} не запущен"
	kill -USR1 $pid
}

# Один прогон iperf3 через туннель: сервер в nsB, клиент в nsA. Аргументы
# функции передаются клиенту iperf3 (-t секунды, -R — обратное направление,
# -b — ограничить скорость). Вывод — вывод клиента iperf3.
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

# Запустить tcpdump на br0 в nsB (через него идёт трафик всех абонентов) с
# записью в файл $1 и дождаться, пока он реально начнёт слушать (иначе первые
# пакеты не попадут в дамп). Остальные аргументы ($2...) передаются tcpdump —
# например, «-B 65536» (буфер ядра побольше).
# Пакеты пишутся целиком (Р-15).
start_capture() {
	local file=$1
	shift
	mkdir -p "$CAPTURES"
	rm -f "$file"
	# Лог обнуляем ДО запуска: иначе цикл ниже мог бы найти «listening on» в
	# логе прошлого запуска раньше, чем новый tcpdump его перезапишет.
	: >"$RUN/tcpdump.log"
	# -n — без DNS; -U — писать каждый пакет сразу; --immediate-mode — без
	# накопления в буфере ядра; -Z root — не сбрасывать права (иначе tcpdump не
	# сможет писать в наш каталог). Через ip netns exec напрямую, а не через
	# ns_b: тогда $! — это PID самого tcpdump.
	ip netns exec "$NS_B" tcpdump -i "$BR" -n -U --immediate-mode -Z root -w "$file" "$@" 2>"$RUN/tcpdump.log" &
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

# Журнал ключей сервера-прокси: по нему диссектор расшифровывает пакеты (Р-34);
# без него виден только заголовок.
KEYLOG="$RUN/keylog.txt"

# Полный цикл записи дампа: чистый стенд → нужный режим → tcpdump → ping с
# обоих абонентов → стоп. Стенд пересоздаётся каждый раз, чтобы в дамп попали
# handshake WireGuard и начало сессий obfs. В режиме с обёрткой посреди записи
# абоненту A даётся команда сменить правило — смена тоже попадает в дамп.
# $1 — скрипт режима (up-baseline.sh / up-obfuscated.sh), $2 — файл дампа.
run_capture() {
	local up_script=$1 file=$2
	local count=${PING_COUNT:-10} pa pc
	"$ROOT/scripts/setup-netns.sh"
	"$ROOT/scripts/$up_script"
	say "пишу дамп: tcpdump на $BR в $NS_B -> $file"
	start_capture "$file"
	trap 'kill "$TCPDUMP_PID" 2>/dev/null || true' EXIT
	say "ping $TUN_B через туннель от обоих абонентов, по $count пакетов"
	ns_a ping -c "$count" -i 0.5 -q "$TUN_B" | grep -A1 transmitted &
	pa=$!
	sleep 0.2 # абоненты начинают не одновременно — в дампе их легче различить
	ns_c ping -c "$count" -i 0.5 -q "$TUN_B" | grep -A1 transmitted &
	pc=$!
	if [[ $up_script == up-obfuscated.sh ]]; then
		# Команда приходит, пока первое правило ещё в окне старого (3 с после
		# первой смены): клиент отложит её до конца окна — в дампе смена будет
		# примерно на 3-й секунде.
		sleep 1.5
		say "абоненту A: сменить правило сейчас (SIGUSR1)"
		change_rule a
	fi
	wait "$pa"
	wait "$pc"
	stop_capture
	trap - EXIT
	give_back "$CAPTURES"
}
