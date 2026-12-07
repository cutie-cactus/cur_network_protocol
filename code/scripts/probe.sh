#!/usr/bin/env bash
# probe.sh — показать на живом стенде, что чужие пакеты не проходят (Р-4, Р-8).
# Изображаем атакующего в nsA (тот же «провод», что у клиента):
#   1) шлём на сервер-прокси 300 случайных байт с порта 50000;
#   2) перехватываем настоящий пакет клиента и шлём его повторно с порта 50001.
# И всё это время пингуем из nsB через туннель: связь не должна прерваться,
# а атакующий не должен получить ни одного пакета.
# Запуск: sudo scripts/probe.sh   (стенд в режиме obfuscated должен быть поднят)
source "$(dirname "$0")/common.sh"
need_root
need_netns
command -v python3 >/dev/null || die "нужен python3"
[[ -n $(ns_pids "$NS_B" obfs-proxy) ]] || die "прокси не запущены: sudo scripts/up-obfuscated.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

say "перехватываю один настоящий пакет клиент-прокси → сервер-прокси"
# -c 1 — tcpdump сам завершится, записав один пакет, подходящий под фильтр.
ip netns exec "$NS_A" tcpdump -i "$VETH_A" -n -c 1 -U --immediate-mode -Z root \
	-w "$work/one.pcap" "udp src port $CLIENT_BIND_PORT" 2>"$work/tcpdump.log" &
# Ждём, пока tcpdump реально начнёт слушать (как в start_capture), и только
# потом пускаем ping: иначе пакет мог бы проскочить раньше.
for _ in $(seq 50); do
	grep -q "listening on" "$work/tcpdump.log" 2>/dev/null && break
	sleep 0.1
done
grep -q "listening on" "$work/tcpdump.log" || die "tcpdump не запустился: $(cat "$work/tcpdump.log")"
ns_a ping -c 1 -q "$TUN_B" >/dev/null
wait

# Атакующий на Python: читает перехваченный пакет из pcap (24 байта заголовок
# файла + 16 заголовок записи + 14 Ethernet + 20 IPv4 + 8 UDP), шлёт мусор и
# повтор и 3 секунды слушает, не придёт ли что-нибудь в ответ.
attack() {
	ns_a python3 -I - "$IP_A" "$IP_B" "$SERVER_PORT" "$1" "$2" "$work/one.pcap" <<-'PY'
		import os, socket, sys, time
		src, dst, dport, sport, mode, pcap = sys.argv[1:7]
		if mode == "мусор":
		    data = os.urandom(300)
		else:
		    data = open(pcap, "rb").read()[24 + 16 + 14 + 20 + 8:]
		s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
		s.bind((src, int(sport)))
		s.settimeout(0.5)
		s.sendto(data, (dst, int(dport)))
		got, end = 0, time.time() + 3
		while time.time() < end:
		    try:
		        s.recv(2000)
		        got += 1
		    except socket.timeout:
		        pass
		print(f"  атакующий ({mode}, {len(data)} байт с порта {sport}): получено в ответ пакетов: {got}")
	PY
}

for case in "50000 мусор" "50001 повтор"; do
	say "атака: ${case#* }; одновременно ping из $NS_B в туннель"
	ns_b ping -c 6 -i 0.5 -q "$TUN_A" | grep transmitted | sed 's/^/  ping сервер→клиент: /' &
	attack $case
	wait
done

say "что записал сервер-прокси:"
grep -E "выброшен|повтор|сменил" "$RUN/server.log" | tail -3 | sed 's/^/  /'
