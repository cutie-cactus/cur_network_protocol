#!/usr/bin/env bash
# build.sh — собрать obfs-proxy (Р-17). root не нужен.
#   CGO_ENABLED=0 — без привязки к системной библиотеке C (glibc): бинарник
#                   статический и запустится на любом x86-64 Linux, даже старом;
#   -trimpath     — не зашивать в бинарник пути с этой машины.
# Зависимость golang.org/x/crypto (и её x/sys/cpu) лежит в vendor/, интернет не нужен.
source "$(dirname "$0")/common.sh"
command -v go >/dev/null || die "нет Go (нужна версия 1.24 или новее)"
cd "$ROOT"
CGO_ENABLED=0 go build -trimpath -o obfs-proxy .
# Утилита file показывает, что бинарник статический; если её нет — не страшно.
if command -v file >/dev/null; then
	say "собрано: $(file -b obfs-proxy | cut -d, -f1-2,4)"
else
	say "собрано: obfs-proxy"
fi
