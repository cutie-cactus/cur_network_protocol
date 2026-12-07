#!/usr/bin/env bash
# capture-baseline.sh — дамп «до»: чистый WireGuard без обёртки.
# Пересоздаёт стенд, поднимает baseline, пишет captures/before.pcap,
# пока идёт ping через туннель. Стенд после этого остаётся поднятым.
# Запуск: sudo scripts/capture-baseline.sh   (число пингов: PING_COUNT=10)
source "$(dirname "$0")/common.sh"
need_root

run_capture up-baseline.sh "$CAPTURES/before.pcap"
say "дамп готов: captures/before.pcap"
command -v tshark >/dev/null && "$ROOT/scripts/analyze.sh" "$CAPTURES/before.pcap"
