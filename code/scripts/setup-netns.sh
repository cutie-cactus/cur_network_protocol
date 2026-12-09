#!/usr/bin/env bash
# setup-netns.sh — создать «три машины и коммутатор»: неймспейсы nsA и nsC
# (абоненты) и nsB (сервер). В nsB — мост br0, к нему два кабеля veth:
# vethA <-> vethBA и vethC <-> vethBC (Р-13, Р-30).
# Запуск: sudo scripts/setup-netns.sh
source "$(dirname "$0")/common.sh"
need_root

# Если стенд уже есть — сносим и создаём заново, чтобы начать с чистого листа.
if ip netns list | grep -qwE "$NS_A|$NS_B|$NS_C"; then
	say "стенд уже существует — пересоздаю"
	"$ROOT/scripts/teardown.sh"
fi

mkdir -p "$RUN"
give_back "$RUN"

say "создаю неймспейсы $NS_A, $NS_C (абоненты) и $NS_B (сервер)"
ip netns add "$NS_A"
ip netns add "$NS_B"
ip netns add "$NS_C"

say "создаю кабели $VETH_A <-> $VETH_BA и $VETH_C <-> $VETH_BC"
# veth — виртуальный «кабель» с двумя концами. Сразу кладём концы в разные
# неймспейсы: что ушло в vethA, выходит из vethBA, и наоборот.
ip link add "$VETH_A" netns "$NS_A" type veth peer name "$VETH_BA" netns "$NS_B"
ip link add "$VETH_C" netns "$NS_C" type veth peer name "$VETH_BC" netns "$NS_B"

say "в $NS_B — мост $BR (коммутатор), к нему оба кабеля"
# Мост работает как коммутатор: кадры из vethBA и vethBC попадают в br0, а
# адрес сервера висит на самом br0. Поэтому tcpdump на br0 видит трафик обоих
# абонентов сразу.
ns_b ip link add "$BR" type bridge
ns_b ip link set "$VETH_BA" master "$BR"
ns_b ip link set "$VETH_BC" master "$BR"

# Отключаем IPv6 во всех неймспейсах: иначе ядро само шлёт служебные пакеты
# (Router/Neighbor Solicitation, MLD), и они засоряют дамп.
for ns in "$NS_A" "$NS_B" "$NS_C"; do
	ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=1
	ip netns exec "$ns" sysctl -qw net.ipv6.conf.default.disable_ipv6=1
done

say "назначаю адреса $IP_A, $IP_B (на $BR), $IP_C, поднимаю интерфейсы и lo"
ns_a ip addr add "$IP_A/24" dev "$VETH_A"
ns_c ip addr add "$IP_C/24" dev "$VETH_C"
ns_b ip addr add "$IP_B/24" dev "$BR"
ns_a ip link set "$VETH_A" up
ns_c ip link set "$VETH_C" up
ns_b ip link set "$VETH_BA" up
ns_b ip link set "$VETH_BC" up
ns_b ip link set "$BR" up
# lo нужен обязательно: клиенты-прокси слушают 127.0.0.1:7000, а сервер-прокси
# отдаёт пакеты WireGuard на 127.0.0.1:51820. В новом неймспейсе lo выключен.
for ns in "$NS_A" "$NS_B" "$NS_C"; do
	ip netns exec "$ns" ip link set lo up
done

say "проверяю связность: ping $IP_B из $NS_A и из $NS_C"
# Несколько попыток: сразу после подъёма интерфейсов мосту и ARP нужно мгновение,
# и самый первый ping иногда теряется.
reachable() {
	local ns=$1
	for _ in 1 2 3 4 5; do
		ip netns exec "$ns" ping -c 1 -W 1 "$IP_B" >/dev/null && return 0
	done
	return 1
}
reachable "$NS_A" || die "нет связи nsA → nsB"
reachable "$NS_C" || die "нет связи nsC → nsB"
say "готово. Дальше: sudo scripts/up-baseline.sh или sudo scripts/up-obfuscated.sh"
