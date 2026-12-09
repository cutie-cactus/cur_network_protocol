// common.go — то, что нужно и клиенту, и серверу: лог с ограничением частоты,
// счётчики, строка подробного лога, приведение адресов.
package main

import (
	"encoding/hex"
	"fmt"
	"log"
	"net/netip"
	"os"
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
	clientIdleTimeout  = 120 * time.Second // клиент: тишина от сервера → новая сессия
)

// oldRuleGrace — сколько после смены ещё принимается старое правило (пакеты,
// обогнанные в сети). Пока оно принимается, клиент новую смену не предлагает:
// по одному биту фазы старое правило не отличить от предложенного (Р-33).
// Переменная, а не константа, — чтобы тесты могли её укоротить.
var oldRuleGrace = 3 * time.Second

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
//	WG Handshake Initiation 148 Б [0100000012ab34cd] ▶ ДАННЫЕ с=3f2a0c91 №3 п=1 223 Б (+50 служ. +25 мусор) [3801...]
//
// п= — номер правила: в пакете его нет (только фаза), но сам прокси знает, каким
// правилом упаковал или распаковал пакет. Первые байты в hex на защите
// показывают, во что превращается «01 00 00 00».
func packetLine(arrow string, wg []byte, wire []byte, h Header, slot ruleSlot) string {
	const overhead = Overhead
	return fmt.Sprintf("WG %-20s %4d Б [%s] %s %s с=%08x №%d п=%d %4d Б (+%d служ. +%d мусор) [%s]",
		wgMessageName(wg), len(wg), headHex(wg), arrow,
		h.Type, h.Session, h.Seq, slot.num, len(wire), overhead, len(wire)-overhead-len(wg), headHex(wire))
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

// nextRuleNum — номер следующего правила: по кругу, после 255 идёт 0. Так
// чётность (фаза) у соседних правил всегда разная (SPEC, 7.3; Р-33).
func nextRuleNum(n uint8) uint8 { return n + 1 } // uint8: 255 + 1 = 0

// phase — фаза правила: чётный (0) или нечётный (1) номер.
func (r ruleSlot) phase() uint8 { return r.num & 1 }

// keyLog — журнал ключей для Wireshark (Р-34), как SSLKEYLOGFILE у браузеров:
// на каждую новую сессию — строка с номером сессии, ключами шифра обоих
// направлений и правилом 0. По журналу диссектор расшифровывает пакеты: без
// него в Wireshark виден только заголовок. В журнале секреты: он нужен только для отладки и
// показа и по умолчанию выключен (параметр keylog в конфиге).
type keyLog struct {
	mu sync.Mutex
	f  *os.File
}

// openKeyLog открывает журнал на дозапись; пустой путь — журнала нет (nil).
func openKeyLog(path string) (*keyLog, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &keyLog{f: f}, nil
}

// write дописывает строку о сессии:
//
//	OBFS_SESSION <сессия> <ключ шифра клиент→сервер> <ключ шифра сервер→клиент> <правило 0 словами>
func (k *keyLog) write(session uint32, keys Keys, rule0 Rule) {
	if k == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	fmt.Fprintf(k.f, "OBFS_SESSION %08x %x %x %s\n", session, keys.ClientToServer.raw, keys.ServerToClient.raw, rule0.Words())
}
