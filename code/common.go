// common.go — то, что нужно и клиенту, и серверу: лог с ограничением частоты,
// счётчики, строка подробного лога, приведение адресов.
package main

import (
	"encoding/hex"
	"fmt"
	"log"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// maxUDP — максимальный размер UDP-датаграммы. Буфер такого размера
// гарантированно вмещает любой пакет, и ядро ничего не обрежет.
const maxUDP = 65535

// Тайм-ауты протокола (SPEC, раздел 7.5).
const (
	retransmitInterval = time.Second       // повтор СМЕНЫ без ответа
	oldRuleGrace       = 10 * time.Second  // старое правило ещё принимается
	clientIdleTimeout  = 120 * time.Second // клиент: тишина от сервера → новая сессия
)

// logger — лог одного прокси: обычные записи, подробные (-v) и записи о
// выброшенных пакетах не чаще раза в секунду (Р-16): иначе потоком мусора
// можно раздуть лог.
type logger struct {
	*log.Logger
	verbose bool

	dropMu         sync.Mutex
	dropLastLog    time.Time
	dropSuppressed int

	// Счётчики для итоговой статистики. atomic — их увеличивают разные горутины.
	toWire, toWireBytes atomic.Uint64 // упаковано и отправлено на провод
	toWG, toWGBytes     atomic.Uint64 // распаковано и отдано WireGuard
	control             atomic.Uint64 // служебных пакетов отправлено
	dropped             atomic.Uint64 // выброшено
}

// drop считает выброшенный пакет и пишет о нём, но не чаще раза в секунду;
// сколько записей пропущено — сообщается в следующей.
func (l *logger) drop(format string, args ...any) {
	l.dropped.Add(1)
	l.dropMu.Lock()
	now := time.Now()
	if now.Sub(l.dropLastLog) < time.Second {
		l.dropSuppressed++
		l.dropMu.Unlock()
		return
	}
	skipped := l.dropSuppressed
	l.dropSuppressed = 0
	l.dropLastLog = now
	l.dropMu.Unlock()

	msg := fmt.Sprintf(format, args...)
	if skipped > 0 {
		msg += fmt.Sprintf(" (ещё %d таких событий с прошлой записи не показаны)", skipped)
	}
	l.Print(msg)
}

// stats — итоговая строка при завершении.
func (l *logger) stats() string {
	return fmt.Sprintf("на провод: %d пакетов / %d байт; в WireGuard: %d пакетов / %d байт; служебных: %d; выброшено: %d",
		l.toWire.Load(), l.toWireBytes.Load(), l.toWG.Load(), l.toWGBytes.Load(), l.control.Load(), l.dropped.Load())
}

// packetLine — строка подробного лога: что было и во что превратилось.
// Например:
//
//	WG Handshake Initiation 148 Б [0100000012ab34cd] ▶ ДАННЫЕ с=3f2a0c91 п=1 №3 199 Б (+27 +24 мусор) [3001...]
//
// Первые байты в hex на защите показывают, во что превращается «01 00 00 00».
func packetLine(arrow string, wg []byte, wire []byte, h Header) string {
	return fmt.Sprintf("WG %-20s %4d Б [%s] %s %s с=%08x п=%d №%d %4d Б (+%d +%d мусор) [%s]",
		wgMessageName(wg), len(wg), headHex(wg), arrow,
		h.Type, h.Session, h.Rule, h.Seq, len(wire), FixedOverhead, h.JunkLen, headHex(wire))
}

func headHex(p []byte) string {
	if len(p) > 8 {
		p = p[:8]
	}
	return hex.EncodeToString(p)
}

// wgMessageName называет тип сообщения WireGuard по первому байту — только
// для лога. Ровно этот байт (1–4 и три нуля за ним) — главная сигнатура.
func wgMessageName(p []byte) string {
	if len(p) == 0 {
		return "пусто"
	}
	switch p[0] {
	case 1:
		return "Handshake Initiation"
	case 2:
		return "Handshake Response"
	case 3:
		return "Cookie Reply"
	case 4:
		if len(p) == 32 {
			return "Keepalive" // Transport Data без полезной нагрузки
		}
		return "Transport Data"
	}
	return fmt.Sprintf("тип %d?", p[0])
}

// unmap приводит адрес к обычному виду. Сокет, открытый сразу для IPv4 и
// IPv6, сообщает адреса IPv4 в виде «::ffff:10.0.0.1». Чтобы сравнение
// адресов не зависело от того, как открыт сокет, убираем эту обёртку.
func unmap(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

// ruleSlot — правило вместе с его номером.
type ruleSlot struct {
	num  uint8
	rule Rule
}

// nextRuleNum — номер следующего правила: после 255 идёт 1, а 0 бывает только
// в начале сессии (SPEC, 7.3).
func nextRuleNum(n uint8) uint8 {
	if n == 255 {
		return 1
	}
	return n + 1
}
