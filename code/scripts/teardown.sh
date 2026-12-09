#!/usr/bin/env bash
# teardown.sh — снести стенд: остановить прокси и всё, что работает в
# неймспейсах, удалить интерфейсы WireGuard и сами неймспейсы (вместе с ними
# исчезают veth и мост).
# Запуск: sudo scripts/teardown.sh
source "$(dirname "$0")/common.sh"
need_root

down_tunnel
stop_ns_procs # всё остальное, что осталось в неймспейсах (tcpdump и т.п.)
for ns in "$NS_A" "$NS_B" "$NS_C"; do
	if ip netns list | grep -qw "$ns"; then
		ip netns del "$ns"
		say "удалён неймспейс $ns"
	fi
done
