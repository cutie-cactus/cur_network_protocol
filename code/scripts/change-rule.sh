#!/usr/bin/env bash
# change-rule.sh — дать клиенту-прокси команду сменить правило сейчас, не
# дожидаясь интервала (сигнал SIGUSR1). Для показа: в Wireshark появятся
# СМЕНА и ПРИНЯТО, дальше ДАННЫЕ идут с другой фазой (и с журналом ключей — по
# новому правилу). Если с прошлой смены не прошло 3 с, смена пройдёт, когда окно
# старого правила закончится.
# Запуск: sudo scripts/change-rule.sh [a|c]    (по умолчанию a)
source "$(dirname "$0")/common.sh"
need_root
need_netns

side=${1:-a}
[[ $side == a || $side == c ]] || die "абонент — a или c"
change_rule "$side"
sleep 0.5
say "что записал клиент-прокси абонента ${side^^}:"
grep -E "SIGUSR1|предлагаю|действует|отказал" "$RUN/client-$side.log" | tail -3 | sed 's/^/  /'
