#!/usr/bin/env bash
# wireshark-live.sh — открыть Wireshark с живым захватом с vethA (nsA), Р-15.
# Wireshark не умеет сам заходить в сетевой неймспейс, поэтому tcpdump
# (под sudo, внутри nsA) пишет пакеты в канал «|», а Wireshark (от обычного
# пользователя) читает их из канала: -i - означает «захват со стандартного входа».
# Запуск БЕЗ sudo (пароль спросится только для tcpdump):
#   scripts/wireshark-live.sh            — всё подряд
#   scripts/wireshark-live.sh wg         — сразу с фильтром отображения
# Wireshark запускается в фоне, терминал сразу освобождается.
source "$(dirname "$0")/common.sh"
[[ $EUID -ne 0 ]] || die "запускай без sudo: Wireshark под root запускать не стоит"
need_netns
command -v wireshark >/dev/null || die "нет wireshark"
# Захватом (даже из канала) у Wireshark занимается программа dumpcap. Во многих
# дистрибутивах её разрешено запускать только группе wireshark.
dumpcap=$(command -v dumpcap || echo /usr/bin/dumpcap)
[[ -x $dumpcap ]] || die "нет прав на $dumpcap. Добавь себя в группу wireshark:
  sudo usermod -aG wireshark \$USER
и перелогинься (или в этом терминале: newgrp wireshark)"

filter=()
[[ -n ${1:-} ]] && filter=(-Y "$1")

# Пароль sudo спрашиваем сейчас, пока терминал наш: фоновый процесс ввести
# его уже не сможет. Дальше sudo -n («не спрашивать») использует этот вход.
sudo -v
# На некоторых машинах sudo не запоминает пароль между вызовами
# (timestamp_timeout=0). Тогда фоновый tcpdump молча не запустился бы, а
# Wireshark открылся бы пустым. Проверяем это здесь и объясняем, что делать.
sudo -n true 2>/dev/null || die "sudo на этой машине не запоминает пароль, фоновый захват не запустится.
Запусти захват вручную (спросит пароль, займёт терминал):
  sudo ip netns exec $NS_A tcpdump -i $VETH_A -n -U --immediate-mode -Z root -w - | wireshark -k -i - -t a"

# -t a — показывать абсолютное время (часы:минуты:секунды), как в логах
# прокси; по умолчанию Wireshark показывает секунды от начала захвата.
# Скобки и & — весь конвейер уходит в фон, вывод Wireshark не засоряет терминал.
(sudo -n ip netns exec "$NS_A" tcpdump -i "$VETH_A" -n -U --immediate-mode -Z root -w - 2>/dev/null |
	wireshark -k -i - -t a "${filter[@]}" >/dev/null 2>&1) &
say "Wireshark запущен (захват с $VETH_A), терминал свободен"
