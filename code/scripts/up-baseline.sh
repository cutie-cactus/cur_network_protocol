#!/usr/bin/env bash
# up-baseline.sh — WireGuard напрямую, без обёртки: клиенты wg0 и wg2 шлют
# пакеты прямо на wg1 сервера (10.0.0.2:51820). Это «до» для сравнения.
#
#   wg0 (nsA) ─┐
#              ├──── открытый WireGuard ────▶ wg1 10.0.0.2:51820 (nsB)
#   wg2 (nsC) ─┘
#
# Запуск: sudo scripts/up-baseline.sh
source "$(dirname "$0")/common.sh"
need_root
need_netns

down_tunnel # если был поднят другой режим — убираем его
say "поднимаю WireGuard: endpoint клиентов = $IP_B:$WG_PORT_B (напрямую, без прокси)"
up_wireguard direct
say "готово. Проверка: sudo ip netns exec $NS_A ping $TUN_B   (и из $NS_C)"
