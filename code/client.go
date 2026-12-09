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
	keylog  *keyLog        // журнал ключей для Wireshark; nil — выключен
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
	// предложена. ДАННЫЕ сервера по предложенному правилу считаются
	// подтверждением, только если их номер больше (Р-31).
	pendingSince uint32
	// pendingFirst — номер пакета первой СМЕНЫ с этим предложением (повторы
	// идут с номерами больше). ПРИНЯТО и ОТКАЗ называют номер пакета СМЕНЫ, на
	// которую отвечают: ответ на текущее предложение — номер не меньше этого (Р-36).
	pendingFirst uint32
	maxServerSeq uint32 // наибольший номер обработанного пакета сервера

	lastChange time.Time // когда правило последний раз сменилось (или сервер отказал)
	traffic    bool      // были ли ДАННЫЕ после последней смены
	wanted     bool      // команда «сменить сейчас» ждёт, пока старое правило перестанет приниматься
}

func NewClient(wgConn, srvConn *net.UDPConn, server netip.AddrPort, keys Keys, rule0 Rule, every time.Duration, kl *keyLog, l *logger) *Client {
	return &Client{
		wgConn: wgConn, srvConn: srvConn, server: unmap(server),
		keys: keys, rule0: rule0, every: every, keylog: kl, log: l,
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
		slot := s.send
		h := Header{Session: s.id, Seq: s.seq}
		pkt, _ := SealData(c.keys.ClientToServer, h, slot.phase(), slot.rule, wg) // ошибки нет: wgType уже проверен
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
			c.log.Print(packetLine("▶", wg, pkt, h, slot))
		}
		c.sendControl(change)
	}
}

// fromServer: пакет от сервера → проверка → ДАННЫЕ в WireGuard или служебный.
func (c *Client) fromServer() {
	buf := make([]byte, maxUDP)
	scratch := make([]byte, maxUDP) // сюда расшифровываются пакеты под шифром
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
		if err != nil {
			c.log.drop("выброшен пакет %d байт от сервера: %v", n, err)
			continue
		}
		c.handleServerPacket(pkt, h, scratch)
	}
}

// handleServerPacket — пакет от сервера (SPEC, раздел 8, клиент). Подлинность
// проверяется здесь: способ проверки зависит от типа и правила. Время
// последнего пакета от сервера обновляется только после того, как пакет
// успешно обработан: отброшенный пакет не держит сессию живой (SPEC, 8).
func (c *Client) handleServerPacket(pkt []byte, h Header, scratch []byte) {
	now := time.Now()
	k := c.keys.ServerToClient

	c.mu.Lock()
	s := c.s
	if s == nil || h.Session != s.id {
		c.mu.Unlock()
		c.log.drop("выброшен %v от сервера: сессия %08x не текущая", h.Type, h.Session)
		return
	}

	if h.Type == TypeData {
		// Номера правила в пакете нет — только фаза. По ней выбираем правило из
		// известных: текущее, старое или предложенное (Р-33).
		slot, switching, ok := c.ruleForDataLocked(h.Phase, h.Seq, now)
		if !ok {
			c.mu.Unlock()
			c.log.drop("выброшены ДАННЫЕ фазы %d: к ней не подходит ни одно известное правило", h.Phase)
			return
		}
		wg, err := OpenData(k, h, slot.rule, pkt, scratch)
		if err != nil {
			c.mu.Unlock()
			c.log.drop("выброшены ДАННЫЕ (правило №%d): %v", slot.num, err)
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
			c.log.Print(packetLine("◀", wg, pkt, h, slot))
		}
		if _, err := c.wgConn.WriteToUDPAddrPort(wg, peer); err != nil {
			c.log.drop("ошибка отправки в WireGuard %s: %v", peer, err)
			return
		}
		c.log.toWG.Add(1)
		c.log.toWGBytes.Add(uint64(len(wg)))
		return
	}

	// Служебные пакеты всегда под шифром (Р-34).
	body, err := OpenAEAD(k.AEAD, pkt, scratch)
	if err != nil {
		c.mu.Unlock()
		c.log.drop("выброшен %v от сервера: %v", h.Type, err)
		return
	}
	switch h.Type {
	case TypeAccept, TypeReject:
		// Ответ засчитывается, только если он на текущую СМЕНУ: тот же номер
		// правила и то же правило, а в ответе — номер пакета одной из СМЕН этого
		// предложения (первой или повторной). Иначе это ответ на прошлую смену,
		// в том числе повторённый кем-то другим (Р-31, Р-36). На номера пакетов
		// самого сервера не полагаемся: после его перезапуска они начинаются
		// заново.
		num, rule, changeSeq, err := DecodeAnswer(body)
		if err != nil || s.pending == nil || num != s.pending.num || rule != s.pending.rule ||
			changeSeq < s.pendingFirst || changeSeq > s.seq {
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
		// Сервер не помнит сессию (перезапущен) или стороны разошлись в
		// правилах. Сессию забываем: следующий пакет WireGuard начнёт новую
		// обычным путём — ДАННЫЕ №1 и сразу СМЕНА №2, из одной горутины, в
		// таком порядке. Начинать сессию отсюда одной СМЕНОЙ нельзя: ДАННЫЕ из
		// другой горутины могли бы обогнать её, и сервер, не узнав в них начала
		// сессии, ответил бы новым СБРОСОМ (SPEC, 7.4; Р-36).
		c.log.Printf("сессия %08x: сервер прислал СБРОС — забываю её, следующий пакет WireGuard начнёт новую", s.id)
		c.s = nil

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

// ruleForDataLocked — каким правилом распаковать ДАННЫЕ фазы phase (SPEC, 7.3):
//   - фаза текущего правила — текущим;
//   - фаза предложенного, и пакет новее предложения (seq) — предложенным: сервер
//     уже шлёт по нему, значит, принял его, даже если ПРИНЯТО потерялось;
//     switching — после успешной распаковки перейти на него;
//   - фаза старого, пока оно ещё принимается, — старым.
//
// Предложенное и старое правило одной фазы одновременно не живут: пока старое
// принимается, новую смену клиент не предлагает (tick).
func (c *Client) ruleForDataLocked(phase uint8, seq uint32, now time.Time) (slot ruleSlot, switching, ok bool) {
	s := c.s
	switch {
	case phase == s.send.phase():
		return s.send, false, true
	case s.pending != nil && phase == s.pending.phase() && seq > s.pendingSince:
		return *s.pending, true, true
	case s.old != nil && phase == s.old.phase() && now.Before(s.oldUntil):
		return *s.old, false, true
	}
	return ruleSlot{}, false, false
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
	case !force && !s.wanted && !(s.traffic && now.Sub(s.lastChange) >= c.every):
		// Менять не пора. Без трафика правило не меняем вовсе: иначе раз в
		// минуту по пустому туннелю ходили бы СМЕНА и ПРИНЯТО — заметный ритм.
	case now.Before(s.oldUntil):
		// Старое правило ещё принимается. Предложи мы сейчас новое, у него была
		// бы та же фаза, что у старого, и ДАННЫЕ этой фазы было бы не различить
		// (Р-33). Откладываем до конца окна; команду запоминаем.
		if force {
			c.log.Printf("сессия %08x: сменю правило через %v — старое №%d ещё принимается",
				s.id, s.oldUntil.Sub(now).Round(100*time.Millisecond), s.old.num)
			s.wanted = true
		}
	default:
		s.wanted = false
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
	c.keylog.write(id, c.keys, c.rule0)
}

// proposeLocked выбирает новое правило и возвращает пакет СМЕНА.
// Правило — случайное из 18 комбинаций, кроме текущей (SPEC, 7.3).
func (c *Client) proposeLocked(now time.Time) []byte {
	s := c.s
	var candidates []Rule
	for _, r := range AllRules() {
		if r != s.send.rule {
			candidates = append(candidates, r)
		}
	}
	s.pending = &ruleSlot{nextRuleNum(s.send.num), candidates[mrand.IntN(len(candidates))]}
	s.pendingSent, s.pendingSince, s.pendingFirst = now, s.maxServerSeq, s.seq+1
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
	h := Header{Type: TypeChange, Session: s.id, Seq: s.seq}
	return SealControl(c.keys.ClientToServer.AEAD, h, EncodeRule(s.pending.num, s.pending.rule), changeMinJunk, MaxJunk)
}

// switchLocked — сервер подтвердил предложенное правило: только теперь
// переходим на него, как в TCP — сначала подтверждение, потом новое. Старое
// ещё oldRuleGrace принимаем — пакеты в сети могут обгонять друг друга.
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
