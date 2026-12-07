// relay.go — UDP-реле: принимает пакеты с одной стороны, преобразует
// (упаковывает или распаковывает) и отправляет на другую сторону.
//
// Клиент и сервер устроены ОДИНАКОВО (Р-2), отличаются только тем, на какой
// стороне «чистый» WireGuard, а на какой — обфусцированный трафик:
//
//	клиент:  WG-клиент ──чистый──▶ [listen 127.0.0.1:7000]    ──Wrap──▶   [upstream → сервер-прокси]
//	сервер:  клиент-прокси ──обф.──▶ [listen 10.0.0.2:40000] ──Unwrap──▶ [upstream → 127.0.0.1:51820 WG]
//
// У реле два сокета:
//   - listen   — «слушающий»: принимает пакеты от кого угодно и запоминает,
//     от кого пришёл последний пакет (адрес собеседника);
//   - upstream — сокет для связи с одним фиксированным адресом (upstreamAddr).
//     Он НЕ «подключён» (без connect): при каждой отправке ядро заново
//     выбирает маршрут и адрес отправителя. Поэтому реле переживает смену
//     IP-адреса своей машины — ноутбук перешёл в другую сеть (Р-20).
//
// Ответы, пришедшие в upstream, отправляются обратно на запомненный адрес
// собеседника. Это и есть обратный маппинг адресов, как в NAT для UDP:
// у UDP нет соединений, поэтому «куда отвечать» приходится запоминать самим (Р-3).
package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// maxUDP — максимальный размер UDP-датаграммы. Буфер такого размера
// гарантированно вмещает любой пакет, и ядро ничего не обрежет.
const maxUDP = 65535

// Relay — одно работающее реле (один экземпляр client или server).
type Relay struct {
	listen   *net.UDPConn // слушающий сокет, принимает от любого адреса
	upstream *net.UDPConn // неподключённый сокет для обмена с upstreamAddr (Р-20)

	// upstreamAddr — единственный адрес, с которым работает сокет upstream:
	// туда пишем и только оттуда принимаем. У клиента это сервер-прокси,
	// у сервера — настоящий WireGuard.
	upstreamAddr netip.AddrPort

	// listenIsPlain = true у клиента: на listen приходит чистый WireGuard,
	// значит listen→upstream надо упаковывать, upstream→listen — распаковывать.
	// У сервера наоборот (false).
	listenIsPlain bool

	obfs    *Obfuscator
	log     *log.Logger
	verbose bool // печатать ли строку лога на каждый пакет

	mu     sync.Mutex     // защищает peer и peerTS: их читают и пишут две горутины
	peer   netip.AddrPort // адрес собеседника на стороне listen
	peerTS int64          // наибольшая метка времени среди пакетов, принятых с адреса peer (Р-8)

	// Ограничение частоты записей о выброшенных пакетах (Р-16): не чаще
	// одной в секунду, иначе потоком мусора можно раздуть лог.
	dropMu         sync.Mutex
	dropLastLog    time.Time
	dropSuppressed int

	// Счётчики для итоговой статистики. atomic — потому что их увеличивают
	// разные горутины, а печатает третья.
	fwdPackets, fwdBytes   atomic.Uint64 // listen → upstream
	backPackets, backBytes atomic.Uint64 // upstream → listen
	dropped                atomic.Uint64 // выброшенные пакеты
}

// NewRelay собирает реле из уже открытых сокетов. Сокеты открывает main.go,
// а тесты подставляют свои — поэтому открытие вынесено наружу.
// upstreamAddr — адрес, с которым работает сокет upstream.
func NewRelay(listen, upstream *net.UDPConn, upstreamAddr netip.AddrPort, listenIsPlain bool, obfs *Obfuscator, logger *log.Logger, verbose bool) *Relay {
	return &Relay{
		listen:        listen,
		upstream:      upstream,
		upstreamAddr:  unmap(upstreamAddr),
		listenIsPlain: listenIsPlain,
		obfs:          obfs,
		log:           logger,
		verbose:       verbose,
	}
}

// Run запускает два независимых цикла пересылки (по одному на направление)
// и ждёт, пока оба не завершатся. Завершаются они, когда вызван Close.
func (r *Relay) Run() {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); r.forwardLoop() }()
	go func() { defer wg.Done(); r.backwardLoop() }()
	wg.Wait()
}

// Close закрывает сокеты. Заблокированные в чтении циклы сразу получат
// ошибку net.ErrClosed и выйдут.
func (r *Relay) Close() {
	r.listen.Close()
	r.upstream.Close()
}

// Stats — строка с итоговой статистикой для лога при завершении.
func (r *Relay) Stats() string {
	return fmt.Sprintf("listen→upstream: %d пакетов / %d байт; upstream→listen: %d пакетов / %d байт; выброшено: %d",
		r.fwdPackets.Load(), r.fwdBytes.Load(), r.backPackets.Load(), r.backBytes.Load(), r.dropped.Load())
}

// forwardLoop: listen → upstream.
// Клиент: пакет от WireGuard → Wrap → на сервер-прокси.
// Сервер: пакет от клиента-прокси → Unwrap → в WireGuard.
func (r *Relay) forwardLoop() {
	buf := make([]byte, maxUDP) // один буфер на весь цикл, без лишних выделений
	for {
		// ReadFromUDPAddrPort возвращает не только данные, но и адрес отправителя —
		// он нужен для обратного маппинга.
		n, from, err := r.listen.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return // сокет закрыт через Close — штатный выход
			}
			r.log.Printf("ошибка чтения listen: %v", err)
			continue
		}
		from = unmap(from)
		in := buf[:n]

		// Снимок входящего пакета для лога делаем ДО преобразования: Unwrap
		// расшифровывает на месте и затирает исходные байты.
		var inSnap packetSnapshot
		if r.verbose {
			inSnap = snapshot(in)
		}

		out, ts, err := r.convert(in, r.listenIsPlain)
		if err != nil {
			// Мусор, подделка, чужой ключ: молча (для отправителя) выбрасываем.
			// Ничего не пересылаем и адрес собеседника не трогаем.
			r.logDrop("выброшен пакет %d байт от %s: %v", n, from, err)
			continue
		}

		// Решаем, от кого этот пакет, и не пора ли обновить адрес собеседника.
		//   - Клиент: меток времени на этой стороне нет (convert вернул ts = 0),
		//     rememberPeer просто запоминает, откуда пишет локальный WireGuard,
		//     и всегда отвечает «принять». Проверить отправителя здесь нечем:
		//     пакет WireGuard приходит открытым. Поэтому адрес сменит любая
		//     локальная программа, написавшая на этот порт, — это сознательная
		//     граница модели угроз (Р-3): противник — DPI в сети, а не сосед
		//     по машине.
		//   - Сервер: адрес меняется только на подлинный пакет со свежей меткой.
		//     Подлинный, но НЕ свежий пакет с чужого адреса — это повтор
		//     перехваченного: rememberPeer отвечает «отклонить», и мы выбрасываем
		//     пакет целиком, не пересылая в WireGuard (Р-8).
		if !r.rememberPeer(from, ts) {
			continue
		}

		// Сокет upstream не подключён, поэтому адрес назначения указываем при
		// каждой отправке. Ядро каждый раз заново ищет маршрут и подставляет
		// адрес отправителя — тот, что у машины сейчас. Если сеть в этот момент
		// недоступна (ноутбук переключается между сетями), отправка вернёт
		// ошибку: пакет теряем, а следующий уйдёт уже с нового адреса (Р-20).
		if _, err := r.upstream.WriteToUDPAddrPort(out, r.upstreamAddr); err != nil {
			r.logDrop("ошибка отправки в upstream (%d байт): %v", len(out), err)
			continue
		}
		r.fwdPackets.Add(1)
		r.fwdBytes.Add(uint64(len(out)))
		if r.verbose {
			r.logPacket("▶", inSnap, snapshot(out))
		}
	}
}

// backwardLoop: upstream → listen (ответы).
// Клиент: ответ от сервера-прокси → Unwrap → в WireGuard.
// Сервер: ответ от WireGuard → Wrap → клиенту-прокси.
func (r *Relay) backwardLoop() {
	buf := make([]byte, maxUDP)
	for {
		n, from, err := r.upstream.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			r.log.Printf("ошибка чтения upstream: %v", err)
			continue
		}
		// Неподключённый сокет принимает датаграммы от кого угодно, поэтому
		// отправителя проверяем сами: принимаем только от upstreamAddr.
		// (Подключённому сокету чужие пакеты отсеивало бы ядро; это цена
		// решения Р-20.) Без проверки на сервере кто угодно мог бы прислать
		// сюда открытый пакет, и реле упаковало бы его и отправило клиенту.
		if unmap(from) != r.upstreamAddr {
			r.logDrop("выброшен пакет %d байт от %s: в upstream принимаются только пакеты от %s", n, from, r.upstreamAddr)
			continue
		}
		in := buf[:n]

		// Куда отвечать — берём запомненный адрес собеседника.
		peer := r.currentPeer()
		if !peer.IsValid() {
			r.logDrop("выброшен ответ %d байт: ещё неизвестно, кому его отдать", n)
			continue
		}

		var inSnap packetSnapshot
		if r.verbose {
			inSnap = snapshot(in)
		}

		// В этом направлении преобразование обратное: у клиента распаковываем,
		// у сервера упаковываем.
		out, _, err := r.convert(in, !r.listenIsPlain)
		if err != nil {
			r.logDrop("выброшен ответ %d байт: %v", n, err)
			continue
		}

		if _, err := r.listen.WriteToUDPAddrPort(out, peer); err != nil {
			r.logDrop("ошибка отправки на %s (%d байт): %v", peer, len(out), err)
			continue
		}
		r.backPackets.Add(1)
		r.backBytes.Add(uint64(len(out)))
		if r.verbose {
			r.logPacket("◀", snapshot(out), inSnap)
		}
	}
}

// convert: если на входе чистый WireGuard — упаковать, иначе — проверить и
// распаковать. Для распаковки возвращает и метку времени отправителя.
func (r *Relay) convert(in []byte, inIsPlain bool) ([]byte, int64, error) {
	if inIsPlain {
		out, err := r.obfs.Wrap(in)
		return out, 0, err
	}
	return r.obfs.Unwrap(in)
}

// rememberPeer решает судьбу пакета, пришедшего на listen с адреса addr, и
// при необходимости обновляет адрес собеседника. ts — метка времени пакета.
// Возвращает true, если пакет можно пересылать дальше, и false, если его
// надо выбросить (Р-8).
//
// Метки есть только у сервера: к нему на listen приходят упакованные пакеты.
// У клиента на listen приходит открытый WireGuard без метки (ts = 0), поэтому
// правило «чужой адрес — только со свежей меткой» там не применяется: это
// проверка r.listenIsPlain в случае 2, а не сравнение метки с нулём.
//
// Три случая:
//  1. Пакет с текущего адреса собеседника — принять. Метку запоминаем, только
//     если она больше прежней: пакеты в сети могут обгонять друг друга, и
//     опоздавший пакет настоящего клиента — не повод его терять и не повод
//     откатывать метку назад.
//  2. Пакет с ДРУГОГО адреса, а метка не свежее запомненной — отклонить.
//     Настоящий клиент, сменивший адрес, прислал бы метку свежее (его метки
//     только растут). Значит, это повтор перехваченного пакета: адрес не
//     меняем и сам пакет в WireGuard не пересылаем.
//  3. Пакет с другого адреса и со свежей меткой (или адреса ещё нет) —
//     принять и запомнить новый адрес: клиент переехал (сменил порт, сеть, NAT).
func (r *Relay) rememberPeer(addr netip.AddrPort, ts int64) bool {
	r.mu.Lock()
	old := r.peer
	switch {
	case old == addr: // случай 1
		if ts > r.peerTS {
			r.peerTS = ts
		}
		r.mu.Unlock()
		return true
	case !r.listenIsPlain && old.IsValid() && ts <= r.peerTS: // случай 2 (только сервер)
		r.mu.Unlock()
		// logDrop увеличивает счётчик «выброшено» и пишет в лог не чаще раза
		// в секунду (Р-16), так что потоком повторов лог не раздуть.
		r.logDrop("выброшен повтор: пакет с %s не свежее последнего от %s, адрес не меняем", addr, old)
		return false
	}
	// случай 3
	r.peer = addr
	r.peerTS = ts
	r.mu.Unlock()
	if old.IsValid() {
		r.log.Printf("собеседник сменил адрес: %s → %s", old, addr)
	} else {
		r.log.Printf("запомнили собеседника: %s (ответы пойдут туда)", addr)
	}
	return true
}

// unmap приводит адрес к обычному виду. Сокет, открытый сразу для IPv4 и
// IPv6, сообщает адреса IPv4 в виде «::ffff:10.0.0.1». Чтобы сравнение
// адресов не зависело от того, как открыт сокет, убираем эту обёртку.
func unmap(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

func (r *Relay) currentPeer() netip.AddrPort {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.peer
}

// logDrop считает выброшенный пакет и пишет об этом в лог, но не чаще раза
// в секунду; сколько записей пропущено — сообщается в следующей (Р-16).
func (r *Relay) logDrop(format string, args ...any) {
	r.dropped.Add(1)
	r.dropMu.Lock()
	now := time.Now()
	if now.Sub(r.dropLastLog) < time.Second {
		r.dropSuppressed++
		r.dropMu.Unlock()
		return
	}
	skipped := r.dropSuppressed
	r.dropSuppressed = 0
	r.dropLastLog = now
	r.dropMu.Unlock()

	msg := fmt.Sprintf(format, args...)
	if skipped > 0 {
		msg += fmt.Sprintf(" (ещё %d таких событий с прошлой записи не показаны)", skipped)
	}
	r.log.Print(msg)
}

// packetSnapshot — то, что нужно о пакете для строки подробного лога.
type packetSnapshot struct {
	size int    // длина в байтах
	head string // первые 8 байт в hex
	name string // тип сообщения WireGuard (имеет смысл только для чистого пакета)
}

func snapshot(p []byte) packetSnapshot {
	head := p
	if len(head) > 8 {
		head = head[:8]
	}
	return packetSnapshot{size: len(p), head: hex.EncodeToString(head), name: wgMessageName(p)}
}

// logPacket печатает строку подробного лога (-v): слева всегда сторона listen,
// справа — сторона upstream, стрелка — направление. Для чистого WireGuard
// пишется тип сообщения и размер, для обфусцированного — размер и разбивка
// «49 служебных + добивка». Первые байты в hex на защите показывают, что
// «01 00 00 00» превращается в случайные байты.
func (r *Relay) logPacket(arrow string, listenSide, upstreamSide packetSnapshot) {
	plain, wire := listenSide, upstreamSide
	if !r.listenIsPlain {
		plain, wire = upstreamSide, listenSide
	}
	p := fmt.Sprintf("WG %-20s %4d Б [%s]", plain.name, plain.size, plain.head)
	w := fmt.Sprintf("обф. %4d Б (+%d служ. +%-2d добивка) [%s]",
		wire.size, FixedOverhead, wire.size-plain.size-FixedOverhead, wire.head)
	if r.listenIsPlain {
		r.log.Printf("%s %s %s", p, arrow, w)
	} else {
		r.log.Printf("%s %s %s", w, arrow, p)
	}
}

// wgMessageName называет тип сообщения WireGuard по первому байту.
// Используется ТОЛЬКО для лога: реле ничего не меняет в пакетах WireGuard.
// Ровно этот байт (1..4 и три нуля за ним) — главная сигнатура для DPI.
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
