#!/usr/bin/env bash
# setup-netns.sh — создать «две машины и провод»: неймспейсы nsA и nsB,
# соединённые veth-парой vethA <-> vethB (Р-13).
# Запуск: sudo scripts/setup-netns.sh
source "$(dirname "$0")/common.sh"
need_root

# Если стенд уже есть — сносим и создаём заново, чтобы начать с чистого листа.
if ip netns list | grep -qwE "$NS_A|$NS_B"; then
	say "стенд уже существует — пересоздаю"
	"$ROOT/scripts/teardown.sh"
fi

mkdir -p "$RUN"
give_back "$RUN"

say "создаю неймспейсы $NS_A (клиент) и $NS_B (сервер)"
ip netns add "$NS_A"
ip netns add "$NS_B"

say "создаю veth-пару $VETH_A <-> $VETH_B"
# veth — виртуальный «кабель» с двумя концами. Сразу кладём концы в разные
# неймспейсы: что ушло в vethA, выходит из vethB, и наоборот.
ip link add "$VETH_A" netns "$NS_A" type veth peer name "$VETH_B" netns "$NS_B"

# Отключаем IPv6 в обоих неймспейсах: иначе ядро само шлёт служебные пакеты
# (Router/Neighbor Solicitation, MLD), и они засоряют дамп.
for ns in "$NS_A" "$NS_B"; do
	ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=1
	ip netns exec "$ns" sysctl -qw net.ipv6.conf.default.disable_ipv6=1
done

say "назначаю адреса $IP_A/24 и $IP_B/24, поднимаю интерфейсы и lo"
ns_a ip addr add "$IP_A/24" dev "$VETH_A"
ns_b ip addr add "$IP_B/24" dev "$VETH_B"
ns_a ip link set "$VETH_A" up
ns_b ip link set "$VETH_B" up
# lo нужен обязательно: клиент-прокси слушает 127.0.0.1:7000, а сервер-прокси
# отдаёт пакеты WireGuard на 127.0.0.1:51820. В новом неймспейсе lo выключен.
ns_a ip link set lo up
ns_b ip link set lo up

say "проверяю связность: ping $IP_B из $NS_A"
ns_a ping -c 1 -W 1 "$IP_B" >/dev/null || die "нет связи между неймспейсами"
say "готово. Дальше: sudo scripts/up-baseline.sh или sudo scripts/up-obfuscated.sh"
