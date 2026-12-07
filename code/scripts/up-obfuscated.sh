#!/usr/bin/env bash
# up-obfuscated.sh — тот же WireGuard, но его трафик идёт через obfs-proxy.
# WireGuard при этом не меняется: его endpoint просто указывает на локальный
# порт клиент-прокси (Р-1).
#
#   wg0 ─▶ client-proxy 127.0.0.1:7000 ══ обёртка ══▶ server-proxy 10.0.0.2:40000 ─▶ wg1 127.0.0.1:51820
#
# Запуск: sudo scripts/up-obfuscated.sh [-q]
#   -q — без построчного лога по каждому пакету (для замера скорости).
# Логи прокси: run/client.log, run/server.log (смотреть: tail -F run/client.log run/server.log)
source "$(dirname "$0")/common.sh"
need_root
need_netns
[[ -x $BIN ]] || die "нет $BIN — сначала собери прокси: scripts/build.sh"

verbose=-v
[[ ${1:-} == -q ]] && verbose=

down_tunnel
say "поднимаю WireGuard: endpoint wg0 = $CLIENT_LISTEN (локальный клиент-прокси)"
up_wireguard "$CLIENT_LISTEN"

# Ключ передаём через переменную окружения, а не флагом: аргументы командной
# строки любой пользователь видит в `ps` (Р-9).
OBFS_PSK=$(obfs_psk)
export OBFS_PSK

# Порты WireGuard (51820 у сервера, 51821 у клиента) снаружи больше не
# нужны: с ними говорят только прокси через lo. Закрываем оба (Р-14).
close_wg_ports

# Старые логи удаляем заранее: ниже ждём строку «старт», и она не должна
# найтись в логе прошлого запуска.
rm -f "$RUN/server.log" "$RUN/client.log"

say "запускаю server-proxy в $NS_B: $IP_B:$SERVER_PORT -> 127.0.0.1:$WG_PORT_B"
start_server_proxy "$verbose"

say "запускаю client-proxy в $NS_A: $CLIENT_LISTEN -> $IP_B:$SERVER_PORT (исходящий порт $CLIENT_BIND_PORT)"
start_client_proxy "$verbose"

# Ждём, пока оба прокси напишут строку «старт»; если упали — показываем лог.
wait_proxy_started "$RUN/server.log"
wait_proxy_started "$RUN/client.log"
give_back "$RUN"

say "готово. Логи: tail -F run/client.log run/server.log"
say "проверка: sudo ip netns exec $NS_A ping $TUN_B"
