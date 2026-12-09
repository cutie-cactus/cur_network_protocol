#!/usr/bin/env bash
# up-obfuscated.sh — тот же WireGuard, но его трафик идёт через obfs-proxy.
# WireGuard не меняется: endpoint клиентов просто указывает на локальный
# клиент-прокси (Р-1).
#
#   wg0 ─▶ client-proxy A 127.0.0.1:7000 ══ obfs ══▶ ┐
#                                                    ├─▶ server-proxy 10.0.0.2:40000 ─▶ wg1 127.0.0.1:51820
#   wg2 ─▶ client-proxy C 127.0.0.1:7000 ══ obfs ══▶ ┘
#
# Запуск: sudo scripts/up-obfuscated.sh [-q] [--only-a]
#   -q       — без строки лога на каждый пакет (для замера скорости);
#   --only-a — поднять только абонента A; абонента C потом добавляет
#              scripts/add-subscriber.sh (показ: абонент появляется без
#              перезапуска сервера-прокси).
# Логи прокси: run/server.log, run/client-a.log, run/client-c.log
source "$(dirname "$0")/common.sh"
need_root
need_netns
[[ -x $BIN ]] || die "нет $BIN — сначала собери прокси: scripts/build.sh"

verbose=-v
clients="a c"
for arg in "$@"; do
	case $arg in
	-q) verbose= ;;
	--only-a) clients=a ;;
	*) die "неизвестный аргумент $arg" ;;
	esac
done

down_tunnel
say "поднимаю WireGuard: endpoint клиентов = $CLIENT_LISTEN (свой клиент-прокси); абоненты: ${clients^^}"
up_wireguard proxy "$clients"
write_proxy_confs

# Порты WireGuard снаружи больше не нужны: с ними говорят только прокси через
# lo. Закрываем (Р-14).
close_wg_ports

# Старые логи удаляем заранее: ниже ждём строку «старт», и она не должна
# найтись в логе прошлого запуска.
rm -f "$RUN/server.log" "$RUN/client-a.log" "$RUN/client-c.log" "$KEYLOG"

say "запускаю server-proxy в $NS_B: $IP_B:$SERVER_PORT -> WireGuard 127.0.0.1:$WG_PORT_B"
start_server_proxy "$verbose"
wait_proxy_started "$RUN/server.log"
for side in $clients; do
	say "запускаю client-proxy абонента ${side^^} в ${CL_NS[$side]}: $CLIENT_LISTEN -> $IP_B:$SERVER_PORT"
	start_client_proxy "$side" "$verbose"
	wait_proxy_started "$RUN/client-$side.log"
done
give_back "$RUN"

say "готово. Логи: tail -F run/server.log run/client-a.log run/client-c.log"
say "проверка: sudo ip netns exec $NS_A ping $TUN_B;  сменить правило: sudo scripts/change-rule.sh a"
