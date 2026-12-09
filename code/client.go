// client.go — клиент-прокси. Принимает открытые пакеты от локального
// WireGuard, упаковывает их правилом текущей сессии и шлёт серверу-прокси;
// ответы сервера распаковывает и отдаёт WireGuard. Сам ведёт сессию:
// начинает её, меняет правило по таймеру и начинает заново после СБРОСА или
// долгой тишины (SPEC, раздел 7; Р-23…Р-25).
//
//	WireGuard ──открыто──▶ [wgConn 127.0.0.1:7000] ──упаковать──▶ [srvConn] ──▶ сервер-прокси
//	WireGuard ◀──открыто── [wgConn]                ◀──распаковать── [srvConn] ◀── сервер-прокси
//
// Три горутины: две пересылают пакеты (по одной на направление), третья —
// таймер: повторы СМЕНЫ и смена правила раз в интервал. Общее состояние
// сессии защищено мьютексом mu.
package main

import (
	"errors"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Client — один клиент-прокси (один абонент).
type Client struct {
	wgConn  *net.UDPConn   // слушает: сюда шлёт локальный WireGuard
	srvConn *net.UDPConn   // для связи с сервером; не подключён, чтобы пережить смену IP (Р-20)
	server  netip.AddrPort // адрес сервера-прокси: только туда шлём и только оттуда принимаем
	keys    Keys           // ключи абонента (из PresharedKey)
	rule0   Rule           // правило 0 из конфига
	every   time.Duration  // интервал смены правила
	log     *logger

	changeNow chan struct{} // команда «сменить правило сейчас» (SIGUSR1)
	done      chan struct{} // закрывается при остановке — останавливает таймер

	mu     sync.Mutex
	wgPeer netip.AddrPort // адрес локального WireGuard: туда отдаём ответы
	s      *clientSession // текущая сессия; nil, пока WireGuard ничего не прислал
}

// clientSession — состояние сессии на стороне клиента (SPEC, 7.1–7.4).
type clientSession struct {
	id       uint32    // номер сессии
	seq      uint32    // номер последнего отправленного пакета
	lastRecv time.Time // когда последний раз пришёл подлинный пакет от сервера

	send     ruleSlot  // правило, по которому отправляем
	old      *ruleSlot // предыдущее правило: ещё принимаем до oldUntil
	oldUntil time.Time

	pending     *ruleSlot // предложенное правило, ответа ещё нет
	pendingSent time.Time // когда СМЕНА отправлена последний раз
	// pendingSince — наибольший номер пакета сервера на момент, когда СМЕНА
	// предложена. Ответ на неё — только пакет с номером больше (Р-31).
	pendingSince uint32
	maxServerSeq uint32 // наибольший номер обработанного пакета сервера

	lastChange time.Time // когда правило последний раз сменилось (или сервер отказал)
	traffic    bool      // были ли ДАННЫЕ после последней смены
}

func NewClient(wgConn, srvConn *net.UDPConn, server netip.AddrPort, keys Keys, rule0 Rule, every time.Duration, l *logger) *Client {
	return &Client{
		wgConn: wgConn, srvConn: srvConn, server: unmap(server),
		keys: keys, rule0: rule0, every: every, log: l,
		changeNow: make(chan struct{}, 1),
		done:      make(chan struct{}),
	}
}

// Run работает, пока не вызван Close.
func (c *Client) Run() {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); c.fromWireGuard() }()
	go func() { defer wg.Done(); c.fromServer() }()
	go c.timer()
	wg.Wait()
	close(c.done)
}

// Close закрывает сокеты: циклы чтения получат net.ErrClosed и выйдут.
func (c *Client) Close() {
	c.wgConn.Close()
	c.srvConn.Close()
}

// ChangeNow — сменить правило, не дожидаясь интервала (по SIGUSR1).
func (c *Client) ChangeNow() {
	select {
	case c.changeNow <- struct{}{}:
	default: // команда уже ждёт — вторая ничего не добавит
	}
}

// fromWireGuard: пакет от WireGuard → ДАННЫЕ → серверу.
func (c *Client) fromWireGuard() {
	buf := make([]byte, maxUDP)
	for {
		n, from, err := c.wgConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			c.log.Printf("ошибка чтения от WireGuard: %v", err)
			continue
		}
		wg := buf[:n]
		// Не WireGuard — не трогаем ни сессию, ни номера пакетов.
		if _, err := wgType(wg); err != nil {
			c.log.drop("выброшен пакет %d байт от %s: %v", n, from, err)
			continue
		}
		now := time.Now()

		c.mu.Lock()
		// Ответы отдаём туда, откуда пишет WireGuard. Проверить отправителя тут
		// нечем: пакет WireGuard открытый; локальные процессы — вне модели
		// угроз (Р-3).
		if from = unmap(from); from != c.wgPeer {
			c.log.Printf("WireGuard пишет с %s", from)
			c.wgPeer = from
		}
		// Сессия нужна новая: её ещё нет, сервер давно молчит (значит, он мог
		// её забыть, SPEC, 7.5) или кончились номера пакетов (SPEC, 7.2).
		started := false
		switch {
		case c.s == nil:
			c.startSessionLocked(now, "первый пакет от WireGuard")
			started = true
		case now.Sub(c.s.lastRecv) > clientIdleTimeout:
			c.startSessionLocked(now, "сервер молчал дольше "+clientIdleTimeout.String())
			started = true
		case c.s.seq == math.MaxUint32:
			c.startSessionLocked(now, "кончились номера пакетов")
			started = true
		}
		s := c.s
		s.seq++
		h := Header{Rule: s.send.num, Session: s.id, Seq: s.seq}
		pkt, _ := SealData(c.keys.ClientToServer, h, s.send.rule, wg) // ошибки нет: wgType уже проверен
		s.traffic = true
		// Первая СМЕНА — сразу следом за первым пакетом сессии: по общему для
		// всех правилу 0 уходит одно-два сообщения (Р-24).
		var change []byte
		if started {
			change = c.proposeLocked(now)
		}
		c.mu.Unlock()

		if c.sendToServer(pkt) && c.log.verbose {
			h, _ := ParseHeader(pkt)
			c.log.Print(packetLine("▶", wg, pkt, h))
		}
		c.sendControl(change)
	}
}

// fromServer: пакет от сервера → проверка → ДАННЫЕ в WireGuard или служебный.
func (c *Client) fromServer() {
	buf := make([]byte, maxUDP)
	for {
		n, from, err := c.srvConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			c.log.Printf("ошибка чтения от сервера: %v", err)
			continue
		}
		// Сокет не подключён и принимает от кого угодно, поэтому отправителя
		// проверяем сами — и даже не разбираем чужие пакеты (Р-20).
		if unmap(from) != c.server {
			c.log.drop("выброшен пакет %d байт от %s: принимаются только пакеты сервера %s", n, from, c.server)
			continue
		}
		pkt := buf[:n]
		h, err := ParseHeader(pkt)
		if err == nil && !Verify(c.keys.ServerToClient, pkt) {
			err = ErrAuth
		}
		if err != nil {
			c.log.drop("выброшен пакет %d байт от сервера: %v", n, err)
			continue
		}
		c.handleServerPacket(pkt, h)
	}
}

// handleServerPacket — подлинный пакет от сервера (SPEC, раздел 8, клиент).
// Время последнего пакета от сервера обновляется только после того, как пакет
// успешно обработан: отброшенный пакет не держит сессию живой (SPEC, 8).
func (c *Client) handleServerPacket(pkt []byte, h Header) {
	now := time.Now()
	body := Body(pkt, h)

	c.mu.Lock()
	s := c.s
	if s == nil || h.Session != s.id {
		c.mu.Unlock()
		c.log.drop("выброшен %v от сервера: сессия %08x не текущая", h.Type, h.Session)
		return
	}
	// Ответ на текущую СМЕНУ — это пакет сервера новее всего, что клиент
	// получил от него до того, как её отправил. Старый пакет (ПРИНЯТО, ОТКАЗ или
	// ДАННЫЕ с тем же номером правила с прошлого круга номеров), повторённый
	// кем-то другим, ответом не считается (Р-31).
	answersPending := s.pending != nil && h.Rule == s.pending.num && h.Seq > s.pendingSince

	switch h.Type {
	case TypeData:
		rule, switching, ok := c.ruleForDataLocked(h.Rule, answersPending, now)
		if !ok {
			c.mu.Unlock()
			c.log.drop("выброшены ДАННЫЕ по незнакомому правилу №%d", h.Rule)
			return
		}
		wg, err := rule.Unpack(body, h.Seq)
		if err != nil {
			c.mu.Unlock()
			c.log.drop("выброшены ДАННЫЕ (правило №%d): %v", h.Rule, err)
			return
		}
		if switching {
			c.switchLocked(now, "первые ДАННЫЕ сервера по новому правилу")
		}
		c.acceptedLocked(h.Seq, now)
		s.traffic = true
		peer := c.wgPeer
		c.mu.Unlock()
		if c.log.verbose {
			c.log.Print(packetLine("◀", wg, pkt, h))
		}
		if _, err := c.wgConn.WriteToUDPAddrPort(wg, peer); err != nil {
			c.log.drop("ошибка отправки в WireGuard %s: %v", peer, err)
			return
		}
		c.log.toWG.Add(1)
		c.log.toWGBytes.Add(uint64(len(wg)))
		return

	case TypeAccept, TypeReject:
		// Ответ засчитывается, только если он на текущую СМЕНУ и в теле то же
		// правило, что предлагали. Иначе это повтор ответа на уже завершённую
		// смену — ничего не делаем.
		rule, err := DecodeRule(body)
		if err != nil || !answersPending || rule != s.pending.rule {
			break
		}
		c.acceptedLocked(h.Seq, now)
		if h.Type == TypeAccept {
			c.switchLocked(now, "ПРИНЯТО")
			break
		}
		c.log.Printf("сессия %08x: сервер отказал в правиле №%d = %v; остаюсь на №%d, следующая попытка через %v",
			s.id, s.pending.num, s.pending.rule, s.send.num, c.every)
		s.pending = nil
		s.lastChange = now

	case TypeReset:
		// Сервер не помнит сессию (перезапущен). Начинаем новую и сразу
		// предлагаем правило 1 — эта СМЕНА и заведёт сессию на сервере (SPEC, 7.4).
		c.startSessionLocked(now, "сервер прислал СБРОС")
		change := c.proposeLocked(now)
		c.mu.Unlock()
		c.sendControl(change)
		return

	default:
		c.log.drop("выброшен %v от сервера: такие шлёт только клиент", h.Type)
	}
	c.mu.Unlock()
}

// acceptedLocked — пакет сервера обработан: сервер жив и помнит сессию.
func (c *Client) acceptedLocked(seq uint32, now time.Time) {
	s := c.s
	if seq > s.maxServerSeq {
		s.maxServerSeq = seq
	}
	s.lastRecv = now
}

// ruleForDataLocked — каким правилом распаковать ДАННЫЕ с номером правила r.
// Принимаем текущее, старое (10 с после перехода) и предложенное, если пакет —
// ответ на текущую СМЕНУ (answersPending): сервер уже шлёт по предложенному,
// значит, он его принял, даже если ПРИНЯТО потерялось (SPEC, 7.3). switching —
// после успешной распаковки надо перейти на предложенное правило.
func (c *Client) ruleForDataLocked(r uint8, answersPending bool, now time.Time) (rule Rule, switching, ok bool) {
	s := c.s
	switch {
	case r == s.send.num:
		return s.send.rule, false, true
	case answersPending:
		return s.pending.rule, true, true
	case s.old != nil && r == s.old.num && now.Before(s.oldUntil):
		return s.old.rule, false, true
	}
	return Rule{}, false, false
}

// timer — повтор СМЕНЫ без ответа и смена правила раз в интервал.
func (c *Client) timer() {
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-t.C:
			c.tick(false)
		case <-c.changeNow:
			c.tick(true)
		}
	}
}

// tick — одна проверка таймера. force — смена по команде.
func (c *Client) tick(force bool) {
	now := time.Now()
	var pkt []byte
	c.mu.Lock()
	s := c.s
	switch {
	case s == nil:
		if force {
			c.log.Printf("сменить правило нельзя: сессии ещё нет (WireGuard ничего не присылал)")
		}
	case now.Sub(s.lastRecv) > clientIdleTimeout:
		// Сервер давно молчит: сессию считаем мёртвой, СМЕНУ не повторяем.
		// Следующий пакет WireGuard начнёт новую сессию.
	case s.pending != nil:
		if force {
			c.log.Printf("смена уже идёт: правило №%d ждёт ответа сервера", s.pending.num)
		}
		if now.Sub(s.pendingSent) >= retransmitInterval {
			c.log.Printf("сессия %08x: ответа на СМЕНУ №%d нет — повторяю", s.id, s.pending.num)
			s.pendingSent = now
			pkt = c.changePacketLocked()
		}
	case force || (s.traffic && now.Sub(s.lastChange) >= c.every):
		// Без трафика правило не меняем: иначе раз в минуту по пустому
		// туннелю ходили бы СМЕНА и ПРИНЯТО — лишний заметный ритм.
		pkt = c.proposeLocked(now)
	}
	c.mu.Unlock()
	c.sendControl(pkt)
}

// startSessionLocked начинает новую сессию: случайный номер, правило 0.
func (c *Client) startSessionLocked(now time.Time, why string) {
	id := RandomSessionID()
	for c.s != nil && id == c.s.id {
		id = RandomSessionID() // новая сессия — новый номер
	}
	c.s = &clientSession{id: id, lastRecv: now, send: ruleSlot{0, c.rule0}}
	c.log.Printf("новая сессия %08x (%s), правило 0 = %v", id, why, c.rule0)
}

// proposeLocked выбирает новое правило и возвращает пакет СМЕНА.
// Правило — случайное из 17 комбинаций, кроме текущей (SPEC, 7.3).
func (c *Client) proposeLocked(now time.Time) []byte {
	s := c.s
	var candidates []Rule
	for _, r := range AllRules() {
		if r != s.send.rule {
			candidates = append(candidates, r)
		}
	}
	s.pending = &ruleSlot{nextRuleNum(s.send.num), candidates[mrand.IntN(len(candidates))]}
	s.pendingSent, s.pendingSince = now, s.maxServerSeq
	c.log.Printf("сессия %08x: предлагаю правило №%d = %v", s.id, s.pending.num, s.pending.rule)
	return c.changePacketLocked()
}

// changePacketLocked — пакет СМЕНА с предложенным правилом.
func (c *Client) changePacketLocked() []byte {
	s := c.s
	if s.seq == math.MaxUint32 {
		return nil // номера кончились: следующий пакет WireGuard начнёт новую сессию
	}
	s.seq++
	h := Header{Type: TypeChange, Rule: s.pending.num, Session: s.id, Seq: s.seq}
	return SealControl(c.keys.ClientToServer, h, s.pending.rule.Encode())
}

// switchLocked — сервер принял предложенное правило: переходим на него.
// Старое ещё 10 с принимаем — пакеты в сети могут обгонять друг друга.
func (c *Client) switchLocked(now time.Time, why string) {
	s := c.s
	old := s.send
	s.old, s.oldUntil = &old, now.Add(oldRuleGrace)
	s.send, s.pending = *s.pending, nil
	s.lastChange, s.traffic = now, false
	c.log.Printf("сессия %08x: действует правило №%d = %v (подтверждение: %s)", s.id, s.send.num, s.send.rule, why)
}

// sendToServer отправляет пакет серверу. Адрес указываем при каждой
// отправке: сокет не подключён, и ядро каждый раз выбирает адрес отправителя
// заново — так переживается смена IP (Р-20).
func (c *Client) sendToServer(pkt []byte) bool {
	if _, err := c.srvConn.WriteToUDPAddrPort(pkt, c.server); err != nil {
		c.log.drop("ошибка отправки серверу (%d байт): %v", len(pkt), err)
		return false
	}
	c.log.toWire.Add(1)
	c.log.toWireBytes.Add(uint64(len(pkt)))
	return true
}

func (c *Client) sendControl(pkt []byte) {
	if pkt != nil && c.sendToServer(pkt) {
		c.log.control.Add(1)
	}
}
