#!/usr/bin/env bash
# wireshark-live.sh — открыть Wireshark с живым захватом с br0 (nsB): через
# мост сервера идёт трафик обоих абонентов (Р-15, Р-30).
# Wireshark не умеет сам заходить в сетевой неймспейс, поэтому tcpdump
# (под sudo, внутри nsB) пишет пакеты в канал «|», а Wireshark (от обычного
# пользователя) читает их из канала: -i - означает «захват со стандартного входа».
# По умолчанию Wireshark загружает диссектор wireshark/obfs.lua — пакеты
# обёртки разобраны по полям, а внутри видно сообщение WireGuard.
# Запуск БЕЗ sudo (пароль спросится только для tcpdump):
#   scripts/wireshark-live.sh                 — с диссектором obfs, всё подряд
#   scripts/wireshark-live.sh --plain         — без диссектора: как видит DPI
#   scripts/wireshark-live.sh 'obfs.type != 0' — с фильтром отображения
# Wireshark запускается в фоне, терминал сразу освобождается.
source "$(dirname "$0")/common.sh"
[[ $EUID -ne 0 ]] || die "запускай без sudo: Wireshark под root запускать не стоит"
need_netns
command -v wireshark >/dev/null || die "нет wireshark"
dumpcap=$(command -v dumpcap || echo /usr/bin/dumpcap)
[[ -x $dumpcap ]] || die "нет прав на $dumpcap. Добавь себя в группу wireshark:
  sudo usermod -aG wireshark \$USER
и перелогинься (или в этом терминале: newgrp wireshark)"

args=(-X "lua_script:$LUA")
if [[ ${1:-} == --plain ]]; then
	# Явно выключаем obfs: если диссектор установлен в папку личных плагинов,
	# Wireshark загружает его сам.
	args=(--disable-protocol obfs)
	shift
fi
[[ -n ${1:-} ]] && args+=(-Y "$1")

# Пароль sudo спрашиваем заранее, в терминале: у фонового tcpdump терминала нет.
sudo -v
sudo -n true 2>/dev/null || die "sudo на этой машине не запоминает пароль, фоновый захват не запустится.
Запусти захват вручную (спросит пароль, займёт терминал):
  sudo ip netns exec $NS_B tcpdump -i $BR -n -U --immediate-mode -Z root -w - | wireshark -k -i - -t a ${args[*]}"
(sudo -n ip netns exec "$NS_B" tcpdump -i "$BR" -n -U --immediate-mode -Z root -w - 2>/dev/null |
	wireshark -k -i - -t a "${args[@]}" >/dev/null 2>&1) &
say "Wireshark запущен (захват с $BR в $NS_B), терминал свободен"
