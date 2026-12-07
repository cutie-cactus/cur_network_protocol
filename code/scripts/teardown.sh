#!/usr/bin/env bash
# teardown.sh — снести стенд целиком: остановить прокси/tcpdump/iperf3,
# удалить неймспейсы. Интерфейсы wg0/wg1 и veth-пара удаляются вместе со
# своими неймспейсами. Можно запускать сколько угодно раз.
# Запуск: sudo scripts/teardown.sh
source "$(dirname "$0")/common.sh"
need_root

down_tunnel
stop_ns_procs # всё остальное, что осталось в неймспейсах (tcpdump и т.п.)
for ns in "$NS_A" "$NS_B"; do
	if ip netns list | grep -qw "$ns"; then
		ip netns del "$ns"
		say "удалён неймспейс $ns"
	fi
done
