#!/usr/bin/env bash
# capture-baseline.sh — дамп «до»: WireGuard без обёртки, ping от обоих
# абонентов. Результат: captures/before.pcap
# Запуск: sudo scripts/capture-baseline.sh
source "$(dirname "$0")/common.sh"
need_root

run_capture up-baseline.sh "$CAPTURES/before.pcap"
say "дамп готов: captures/before.pcap"
command -v tshark >/dev/null && "$ROOT/scripts/analyze.sh" "$CAPTURES/before.pcap"
