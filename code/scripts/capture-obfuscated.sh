#!/usr/bin/env bash
# capture-obfuscated.sh — дамп «после»: тот же WireGuard через obfs-proxy, ping
# от обоих абонентов, посреди записи — смена правила у абонента A по команде.
# Результат: captures/after.pcap и логи прокси captures/after-*.log
# Запуск: sudo scripts/capture-obfuscated.sh
source "$(dirname "$0")/common.sh"
need_root

run_capture up-obfuscated.sh "$CAPTURES/after.pcap"
for log in server client-a client-c; do
	cp "$RUN/$log.log" "$CAPTURES/after-$log.log"
done
give_back "$CAPTURES"
say "дамп готов: captures/after.pcap, логи прокси: captures/after-{server,client-a,client-c}.log"
command -v tshark >/dev/null && "$ROOT/scripts/analyze.sh" "$CAPTURES/after.pcap"
