#!/usr/bin/env bash
# up-baseline.sh — обычный WireGuard БЕЗ обёртки: wg0 шлёт пакеты прямо
# на wg1 (10.0.0.2:51820). Это «до» — то, что DPI легко узнаёт.
# Запуск: sudo scripts/up-baseline.sh
source "$(dirname "$0")/common.sh"
need_root
need_netns

down_tunnel # если был поднят другой режим — убираем его
say "поднимаю WireGuard: endpoint wg0 = $IP_B:$WG_PORT_B (напрямую, без прокси)"
up_wireguard "$IP_B:$WG_PORT_B"

# Специально НЕ пингуем: handshake должен произойти уже под запись дампа.
say "готово. Проверка: sudo ip netns exec $NS_A ping $TUN_B"
