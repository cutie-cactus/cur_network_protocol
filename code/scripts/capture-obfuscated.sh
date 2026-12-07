#!/usr/bin/env bash
# capture-obfuscated.sh — дамп «после»: тот же WireGuard через obfs-proxy.
# Пересоздаёт стенд, поднимает obfuscated, пишет captures/after.pcap,
# пока идёт ping через туннель. Логи прокси копируются рядом с дампом.
# Запуск: sudo scripts/capture-obfuscated.sh   (число пингов: PING_COUNT=10)
source "$(dirname "$0")/common.sh"
need_root

run_capture up-obfuscated.sh "$CAPTURES/after.pcap"
cp "$RUN/client.log" "$CAPTURES/after-client.log"
cp "$RUN/server.log" "$CAPTURES/after-server.log"
give_back "$CAPTURES"
say "дамп готов: captures/after.pcap, логи прокси: captures/after-{client,server}.log"
command -v tshark >/dev/null && "$ROOT/scripts/analyze.sh" "$CAPTURES/after.pcap"
