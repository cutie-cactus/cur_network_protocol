#!/usr/bin/env bash
# add-subscriber.sh — добавить абонента C на работающий сервер, не
# перезапуская сервер-прокси (Р-26). Стенд должен быть поднят с --only-a:
#   sudo scripts/up-obfuscated.sh --only-a
#
# Что происходит:
#   1. в конфигурацию WireGuard сервера (run/wg1.conf) добавляется пир C с
#      PresharedKey и применяется к работающему wg1 (wg syncconf — без разрыва
#      сессии абонента A);
#   2. сервер-прокси раз в секунду проверяет файл, видит изменение и
#      перечитывает абонентов — теперь их два;
#   3. поднимается WireGuard и клиент-прокси абонента C, ping C → сервер идёт.
# Запуск: sudo scripts/add-subscriber.sh
source "$(dirname "$0")/common.sh"
need_root
need_netns
[[ -n $(ns_pids "$NS_B" obfs-proxy) ]] || die "сервер-прокси не запущен: sudo scripts/up-obfuscated.sh --only-a"
[[ -z $(ns_pids "$NS_C" obfs-proxy) ]] || die "абонент C уже работает"

say "добавляю пира C в $RUN/$WG_B.conf и применяю: wg syncconf $WG_B"
write_wg_confs proxy "a c"
ns_b wg syncconf "$WG_B" "$RUN/$WG_B.conf"

say "жду, пока сервер-прокси перечитает конфигурацию WireGuard"
for _ in $(seq 30); do
	grep -q "перечитана" "$RUN/server.log" && break
	sleep 0.1
done
grep "перечитана" "$RUN/server.log" | tail -1 | sed 's/^/  /'

say "поднимаю WireGuard и клиент-прокси абонента C"
ns_c ip link del "$WG_C" 2>/dev/null || true
up_client_wg c
rm -f "$RUN/client-c.log"
start_client_proxy c -v
wait_proxy_started "$RUN/client-c.log"
give_back "$RUN"

say "ping $TUN_B от абонента C"
ns_c ping -c 3 -i 0.5 "$TUN_B"
say "что записал сервер-прокси:"
grep -E "перечитана|новая сессия" "$RUN/server.log" | tail -3 | sed 's/^/  /'
