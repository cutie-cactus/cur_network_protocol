// server.go — сервер-прокси. Принимает пакеты obfs от многих абонентов,
// распаковывает и отдаёт настоящему WireGuard; ответы WireGuard упаковывает
// правилом сессии и шлёт обратно (SPEC, разделы 7 и 8; Р-25, Р-26).
//
//	клиент A ──obfs──▶ ┐                         ┌─ сокет сессии A ──▶ ┐
//	                   ├─▶ [listen 10.0.0.2:40000] ┤                     ├─▶ WireGuard 127.0.0.1:51820
//	клиент C ──obfs──▶ ┘                         └─ сокет сессии C ──▶ ┘
//
// Сессия ищется по номеру сессии из заголовка, а не по адресу: клиент может
// сменить адрес (Р-20). У каждой сессии свой UDP-сокет к WireGuard. WireGuard
// видит каждого абонента со своего порта, а его ответы приходят в сокет своей
// сессии — это и есть обратный маппинг, как в NAT для UDP.
//
// Абоненты — пиры из конфигурации WireGuard с PresharedKey. Файл
// перечитывается, когда меняется: новый пир становится абонентом без
// перезапуска прокси.
package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

// maxSessions — сколько сессий сервер держит одновременно (SPEC, 7.7).
// У каждой свой сокет, а повтор старого первого пакета тоже заводит сессию,
// поэтому число сессий ограничено.
const maxSessions = 1024

// maxSessionsPerSubscriber — сколько сессий одновременно может быть у одного
// абонента. Повтор записанного первого пакета давно забытой сессии заводит
// новую сессию; без этого предела такими повторами можно было бы занять всю
// таблицу (Р-31). Законному клиенту больше одной-двух сессий не нужно: старая
// живёт, пока не истечёт, а новая появляется после перезапуска или тишины.
const maxSessionsPerSubscriber = 8

// resetInterval — СБРОС на один и тот же номер сессии не чаще раза в это время:
// клиенту нужен один, а поток СБРОСОВ на повторы — лишняя нагрузка (Р-31).
const resetInterval = time.Second

// Server — один сервер-прокси.
type Server struct {
	listen     *net.UDPConn
	wgAddr     netip.AddrPort // адрес WireGuard
	wgConfPath string         // откуда брать абонентов
	rule0      Rule
	allow      allowSet
	timeout    time.Duration // сколько молчания сессия живёт
	keylog     *keyLog       // журнал ключей для Wireshark; nil — выключен
	log        *logger

	done chan struct{}  // закрывается при остановке
	wg   sync.WaitGroup // горутины сессий

	mu        sync.Mutex
	subs      []*subscriber
	confStamp string // время изменения и размер прочитанного файла WireGuard
	// confSeen — какими время и размер файла были на прошлой проверке.
	// Перечитываем, только когда файл изменился и потом секунду не менялся:
	// так не прочитаем файл, который как раз дописывается.
	confSeen  string
	sessions  map[uint32]*serverSession
	lastReset map[uint32]time.Time // когда последний раз отвечали СБРОС на номер сессии
}

// subscriber — абонент: пир WireGuard с PresharedKey.
type subscriber struct {
	peer WGPeer
	keys Keys
}

func (s *subscriber) String() string {
	return fmt.Sprintf("%s (%s)", shortKey(s.peer.PublicKey), s.peer.AllowedIPs)
}

// serverSession — состояние одной сессии на сервере.
type serverSession struct {
	id  uint32
	sub *subscriber
	wg  *net.UDPConn // свой сокет к WireGuard

	mu     sync.Mutex
	addr   netip.AddrPort // куда слать ответы
	maxSeq uint32         // наибольший номер пакета клиента (SPEC, 7.6)
	// lastChangeSeq — номер пакета последней обработанной СМЕНЫ: СМЕНА не новее
	// неё — повтор, её выбрасываем (Р-31).
	lastChangeSeq uint32
	seq           uint32 // номер последнего пакета сервера
	lastRecv      time.Time

	send         ruleSlot  // правило, по которому сервер отправляет
	old          *ruleSlot // предыдущее: ещё принимаем
	oldConfirmed bool      // клиент уже прислал пакет по send → old живёт до oldUntil
	oldUntil     time.Time
	// sendSince — номер пакета СМЕНЫ, которая ввела текущее правило. Все ДАННЫЕ
	// клиента по нему идут с номерами больше: клиент переходит только после
	// ответа на эту СМЕНУ. ДАННЫЕ той же фазы с номером меньше — это пакеты
	// позапрошлого правила (у правил n и n−2 фаза одна) или их повтор (Р-36).
	sendSince uint32
	// dead — сессии отправлен СБРОС из-за расхождения: клиент её бросил,
	// janitor закроет её на следующем тике.
	dead   bool
	closed bool
}

func NewServer(listen *net.UDPConn, wgAddr netip.AddrPort, wgConfPath string, rule0 Rule, allow allowSet, timeout time.Duration, kl *keyLog, l *logger) (*Server, error) {
	s := &Server{
		listen: listen, wgAddr: unmap(wgAddr), wgConfPath: wgConfPath,
		rule0: rule0, allow: allow, timeout: timeout, keylog: kl, log: l,
		done:      make(chan struct{}),
		sessions:  map[uint32]*serverSession{},
		lastReset: map[uint32]time.Time{},
	}
	if err := s.reloadSubscribers(true); err != nil {
		return nil, err
	}
	return s, nil
}

// Run работает, пока не вызван Close.
func (s *Server) Run() {
	go s.janitor()
	s.fromClients()
	close(s.done)
	s.mu.Lock()
	for _, sess := range s.sessions {
		s.closeSessionLocked(sess, "")
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *Server) Close() { s.listen.Close() }

// fromClients — главный цикл: пакеты от клиентов-прокси.
func (s *Server) fromClients() {
	buf := make([]byte, maxUDP)
	scratch := make([]byte, maxUDP) // сюда расшифровываются пакеты под шифром
	for {
		n, from, err := s.listen.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			s.log.Printf("ошибка чтения listen: %v", err)
			continue
		}
		from = unmap(from)
		pkt := buf[:n]
		h, err := ParseHeader(pkt)
		if err != nil {
			s.log.drop("выброшен пакет %d байт от %s: %v", n, from, err)
			continue
		}
		s.mu.Lock()
		sess := s.sessions[h.Session]
		s.mu.Unlock()
		// Обычный случай: сессия известна и пакет подлинный для неё. Иначе —
		// сессия незнакома или номер занят другим абонентом: разбираемся в unknown.
		if sess != nil && s.handle(sess, pkt, h, from, scratch) {
			continue
		}
		if sess = s.unknown(pkt, h, from, sess, scratch); sess != nil {
			s.handle(sess, pkt, h, from, scratch)
		}
	}
}

// unknown — пакет незнакомой сессии или не подошедший к ключам своей сессии
// (SPEC, 7.1 и 7.7). Чей это пакет, сервер узнаёт, проверяя его ключами каждого
// абонента по очереди: шифр от правила не зависит, поэтому проверка одна и та же
// для любого пакета. Возвращает новую сессию, если пакет её начинает; nil —
// пакет выброшен или на него ответили СБРОСОМ.
func (s *Server) unknown(pkt []byte, h Header, from netip.AddrPort, taken *serverSession, scratch []byte) *serverSession {
	s.mu.Lock()
	defer s.mu.Unlock()

	var sub *subscriber
	start := false
	for _, cand := range s.subs {
		if taken != nil && cand.peer.PublicKey == taken.sub.peer.PublicKey {
			continue // этим ключом уже проверили
		}
		body, err := OpenAEAD(cand.keys.ClientToServer.AEAD, pkt, scratch)
		if err != nil {
			continue
		}
		sub = cand
		switch h.Type {
		case TypeData:
			// Начало сессии — первый пакет клиента: номер 1, правило 0 (фаза 0).
			start = h.Seq == 1 && h.Phase == 0
		case TypeChange:
			// Или СМЕНА на правило 1, если первый пакет потерялся или опоздал.
			num, _, err := DecodeRule(body)
			start = err == nil && num == 1
		}
		break
	}
	if sub == nil {
		// Мусор, чужой ключ или подделка. Ничего не отвечаем: сканер не
		// должен узнать, что здесь кто-то есть.
		s.log.drop("выброшен пакет %d байт от %s: не подошёл ни один ключ абонентов", len(pkt), from)
		return nil
	}

	// Завести сессию может только её начало. Иначе сервер эту сессию не помнит
	// (перезапущен, сессия истекла) или номер занят — отвечаем СБРОС, клиент
	// начнёт заново (SPEC, 7.4).
	if taken != nil || !start {
		why := "сессия неизвестна"
		if taken != nil {
			why = "номер сессии занят другим абонентом"
		}
		s.resetLocked(sub, h, from, len(pkt), why)
		return nil
	}
	if len(s.sessions) >= maxSessions {
		s.log.drop("выброшен пакет от %s: уже %d сессий — новую не завожу", from, maxSessions)
		return nil
	}
	if !s.makeRoomLocked(sub) {
		s.log.drop("абонент %v: уже %d сессий, и все активны — новую сессию %08x от %s не завожу", sub, maxSessionsPerSubscriber, h.Session, from)
		return nil
	}

	// Свой сокет к WireGuard. Порт выбирает ядро. Если WireGuard на этой же
	// машине (127.0.0.1), сокет привязываем к loopback: снаружи его порт не
	// виден, и чужой пакет на него прийти не может.
	network := "udp4"
	if s.wgAddr.Addr().Is6() {
		network = "udp6"
	}
	var local *net.UDPAddr
	if s.wgAddr.Addr().IsLoopback() {
		local = &net.UDPAddr{IP: s.wgAddr.Addr().AsSlice()}
	}
	conn, err := net.ListenUDP(network, local)
	if err != nil {
		s.log.Printf("не удалось открыть сокет к WireGuard для новой сессии: %v", err)
		return nil
	}
	sess := &serverSession{
		id: h.Session, sub: sub, wg: conn,
		addr: from, lastRecv: time.Now(),
		send: ruleSlot{0, s.rule0},
	}
	s.sessions[h.Session] = sess
	s.log.Printf("новая сессия %08x: абонент %v с %s, правило 0 = %v; к WireGuard с %s",
		h.Session, sub, from, s.rule0, conn.LocalAddr())
	s.keylog.write(h.Session, sub.keys, s.rule0)
	s.wg.Add(1)
	go func() { defer s.wg.Done(); s.fromWireGuard(sess) }()
	return sess
}

// resetLocked отвечает СБРОС абоненту sub на пакет сессии h.Session длиной
// reqLen. СБРОС не длиннее этого пакета и на один номер сессии — не чаще раза
// в секунду: иначе повтором коротких записанных пакетов с чужим адресом
// отправителя можно было бы направлять на этот адрес больше байт, чем отправил
// сам (Р-31). Вызывается под s.mu.
func (s *Server) resetLocked(sub *subscriber, h Header, from netip.AddrPort, reqLen int, why string) {
	now := time.Now()
	if now.Sub(s.lastReset[h.Session]) < resetInterval {
		s.log.drop("абонент %v, сессия %08x от %s: %s — СБРОС уже был меньше секунды назад", sub, h.Session, from, why)
		return
	}
	if reqLen < Overhead {
		s.log.drop("абонент %v, сессия %08x от %s: %s — запрос короче СБРОСА, не отвечаю", sub, h.Session, from, why)
		return
	}
	s.lastReset[h.Session] = now
	s.log.drop("абонент %v, сессия %08x от %s: %s — отвечаю СБРОС", sub, h.Session, from, why)
	reset := SealControl(sub.keys.ServerToClient.AEAD, Header{Type: TypeReset, Session: h.Session}, nil, 0, reqLen-Overhead)
	s.sendTo(reset, from, true)
}

// makeRoomLocked — можно ли завести абоненту sub ещё одну сессию. Если у него
// уже maxSessionsPerSubscriber сессий, вытесняем ту, что молчит дольше всех, —
// но только если она молчит дольше clientIdleTimeout: такую сессию её клиент уже
// бросил и начал новую. Активные сессии не вытесняются никогда, поэтому повторы
// записанных первых пакетов не могут выбить работающего абонента (Р-31).
func (s *Server) makeRoomLocked(sub *subscriber) bool {
	var oldest *serverSession
	var oldestRecv time.Time
	count := 0
	for _, sess := range s.sessions {
		if sess.sub.peer.PublicKey != sub.peer.PublicKey {
			continue
		}
		count++
		sess.mu.Lock()
		recv := sess.lastRecv
		sess.mu.Unlock()
		if oldest == nil || recv.Before(oldestRecv) {
			oldest, oldestRecv = sess, recv
		}
	}
	if count < maxSessionsPerSubscriber {
		return true
	}
	if idle := time.Since(oldestRecv); idle > clientIdleTimeout {
		s.closeSessionLocked(oldest, fmt.Sprintf("вытеснена новой сессией абонента: молчала %v", idle.Round(time.Second)))
		return true
	}
	return false
}

// handle — пакет известной сессии (SPEC, раздел 8, шаги 2–5). Возвращает
// false, если пакет не подлинный для этой сессии: тогда им займётся unknown.
// Адрес сессии и время её последнего пакета меняются только после того, как
// пакет успешно обработан: отброшенный пакет ни на что не влияет (SPEC, 8).
func (s *Server) handle(sess *serverSession, pkt []byte, h Header, from netip.AddrPort, scratch []byte) bool {
	now := time.Now()
	k := sess.sub.keys.ClientToServer

	sess.mu.Lock()
	// Повтор с чужого адреса (SPEC, 7.6): номер пакета не больше наибольшего.
	// Проверяем после проверки подлинности — до неё пакет мог быть и чужим.
	replay := func() bool {
		if from != sess.addr && h.Seq <= sess.maxSeq {
			sess.mu.Unlock()
			s.log.drop("сессия %08x: выброшен повтор с %s (№%d не новее №%d), адрес не меняю", sess.id, from, h.Seq, sess.maxSeq)
			return true
		}
		return false
	}

	if h.Type == TypeData {
		// Номера правила в пакете нет — только фаза (Р-33).
		slot, confirms, ok := sess.ruleForDataLocked(h.Phase, h.Seq, now)
		if !ok {
			// К пакету не подходит ни одно известное правило. Если пакет всё же
			// подлинный и свежий, значит, клиент шлёт по правилу, которого сервер
			// не знает: стороны разошлись — СБРОС, клиент начнёт новую сессию.
			// Старый пакет или повтор (номер не новее) так не срабатывает.
			fresh := h.Seq > sess.maxSeq
			sess.mu.Unlock()
			if !Authentic(k, pkt, scratch) {
				return false
			}
			if fresh {
				sess.mu.Lock()
				sess.dead = true
				sess.mu.Unlock()
				s.mu.Lock()
				s.resetLocked(sess.sub, h, from, len(pkt), "фаза не подходит ни к одному правилу сессии")
				s.mu.Unlock()
			} else {
				s.log.drop("сессия %08x: выброшены ДАННЫЕ фазы %d — старый пакет давно сменённого правила", sess.id, h.Phase)
			}
			return true
		}
		wg, err := OpenData(k, h, slot.rule, pkt, scratch)
		if err != nil {
			sess.mu.Unlock()
			return false
		}
		if replay() {
			return true
		}
		if confirms {
			// Первый пакет клиента по новому правилу: клиент перешёл, старое
			// правило принимаем ещё oldRuleGrace (SPEC, 7.3).
			sess.oldConfirmed, sess.oldUntil = true, now.Add(oldRuleGrace)
		}
		s.acceptedLocked(sess, from, h.Seq, now)
		sess.mu.Unlock()
		if s.log.verbose {
			s.log.Print(packetLine("▶", wg, pkt, h, slot))
		}
		if _, err := sess.wg.WriteToUDPAddrPort(wg, s.wgAddr); err != nil {
			s.log.drop("сессия %08x: ошибка отправки в WireGuard: %v", sess.id, err)
			return true
		}
		s.log.toWG.Add(1)
		s.log.toWGBytes.Add(uint64(len(wg)))
		return true
	}

	// Служебные пакеты всегда под шифром (Р-34).
	body, err := OpenAEAD(k.AEAD, pkt, scratch)
	if err != nil {
		sess.mu.Unlock()
		return false
	}
	if replay() {
		return true
	}
	if h.Type != TypeChange {
		sess.mu.Unlock()
		s.log.drop("сессия %08x: выброшен %v — такие шлёт только сервер", sess.id, h.Type)
		return true
	}
	// Повтор служебного пакета. Клиент каждую СМЕНУ, в том числе повторную,
	// отправляет с новым номером пакета. СМЕНА с номером не новее последней
	// обработанной — это запись, повторённая кем-то другим: обработай мы её,
	// сервер перешёл бы на старое правило, и клиент перестал бы его понимать
	// (SPEC, 7.3; Р-31). Выбрасываем молча.
	if h.Seq <= sess.lastChangeSeq {
		sess.mu.Unlock()
		s.log.drop("сессия %08x: выброшен повтор СМЕНЫ (№%d не новее №%d)", sess.id, h.Seq, sess.lastChangeSeq)
		return true
	}
	sess.lastChangeSeq = h.Seq
	reply, reset := s.changeLocked(sess, h.Seq, body, len(pkt))
	if reset {
		sess.dead = true // клиент начнёт новую сессию, эта больше не нужна
	} else {
		s.acceptedLocked(sess, from, h.Seq, now)
	}
	addr := sess.addr
	sess.mu.Unlock()
	s.sendTo(reply, addr, true)
	return true
}

// acceptedLocked — пакет обработан. Только теперь он может сменить адрес
// сессии (сюда доходят лишь пакеты с другого адреса, но с номером новее всех
// прежних — см. handle). Продлевает жизнь сессии только пакет новее всех
// прежних: опоздавший или повторённый пакет не держит сессию живой (Р-31).
func (s *Server) acceptedLocked(sess *serverSession, from netip.AddrPort, seq uint32, now time.Time) {
	if from != sess.addr {
		s.log.Printf("сессия %08x: клиент сменил адрес %s → %s", sess.id, sess.addr, from)
		sess.addr = from
	}
	if seq > sess.maxSeq {
		sess.maxSeq, sess.lastRecv = seq, now
	}
}

// ruleForDataLocked — каким правилом распаковать ДАННЫЕ клиента фазы phase с
// номером пакета seq: текущим (фаза совпала) или старым (пока оно ещё
// принимается). У текущего и старого фазы разные — путаницы нет. Но фаза
// текущего правила n совпадает с фазой позапрошлого n−2: пакет этой фазы с
// номером не больше СМЕНЫ, которая ввела правило n, — пакет правила n−2 или его
// повтор. Им не распаковываем и переходом его не считаем (Р-36).
// confirms — это первый пакет клиента по новому правилу (после успешной
// распаковки старое правило получит oldRuleGrace, SPEC, 7.3).
func (sess *serverSession) ruleForDataLocked(phase uint8, seq uint32, now time.Time) (slot ruleSlot, confirms, ok bool) {
	switch {
	case phase == sess.send.phase() && seq > sess.sendSince:
		return sess.send, sess.old != nil && !sess.oldConfirmed, true
	case phase == sess.send.phase():
		return ruleSlot{}, false, false // правило n−2
	case sess.old != nil && phase == sess.old.phase() && (!sess.oldConfirmed || now.Before(sess.oldUntil)):
		return *sess.old, false, true
	}
	return ruleSlot{}, false, false
}

// changeLocked — ответ на свежую СМЕНУ с номером пакета changeSeq (SPEC, 7.3):
// ПРИНЯТО, ОТКАЗ или СБРОС (reset). В ПРИНЯТО и ОТКАЗЕ — номер пакета СМЕНЫ, на
// которую отвечаем (Р-36). Ответ не длиннее СМЕНЫ (reqLen): повтором записанной
// СМЕНЫ с чужим адресом нельзя получить усиление.
func (s *Server) changeLocked(sess *serverSession, changeSeq uint32, body []byte, reqLen int) (reply []byte, reset bool) {
	k := sess.sub.keys.ServerToClient.AEAD
	answer := func(t MsgType, num uint8, rule Rule) []byte {
		sess.seq = nextServerSeq(sess.seq)
		return SealControl(k, Header{Type: t, Session: sess.id, Seq: sess.seq},
			EncodeAnswer(num, rule, changeSeq), 0, reqLen-Overhead-answerBody)
	}
	num, rule, err := DecodeRule(body)
	switch {
	case err != nil:
		s.log.Printf("сессия %08x: ОТКАЗ на СМЕНУ — неверное тело", sess.id)
		return answer(TypeReject, 0, Rule{}), false // своё тело не разобрать — в ответе нули
	case num == sess.send.num && rule == sess.send.rule:
		// Повторная СМЕНА на уже принятое правило: ПРИНЯТО потерялось.
		// Отвечаем ещё раз, ничего не меняя.
		return answer(TypeAccept, num, rule), false
	case num != nextRuleNum(sess.send.num):
		// Клиент всегда предлагает номер, следующий за текущим. Другой номер
		// значит, что стороны разошлись (например, сервер завёл сессию заново).
		// Договориться дальше нельзя: СБРОС, клиент начнёт новую сессию.
		s.log.Printf("сессия %08x: СМЕНА на №%d, а ждали №%d — стороны разошлись, отвечаю СБРОС", sess.id, num, nextRuleNum(sess.send.num))
		return SealControl(k, Header{Type: TypeReset, Session: sess.id}, nil, 0, reqLen-Overhead), true
	case !s.allow.Allows(rule):
		s.log.Printf("сессия %08x: ОТКАЗ на СМЕНУ №%d = %v — стратегии нет в allow (%v)", sess.id, num, rule, s.allow)
		return answer(TypeReject, num, rule), false
	}
	// Принимаем. Сервер сразу переходит на новое правило для отправки, а
	// старое продолжает принимать, пока клиент не перейдёт.
	old := sess.send
	sess.old, sess.oldConfirmed = &old, false
	sess.send, sess.sendSince = ruleSlot{num, rule}, changeSeq
	s.log.Printf("сессия %08x: ПРИНЯТО правило №%d = %v", sess.id, num, rule)
	return answer(TypeAccept, num, rule), false
}

// nextServerSeq — следующий номер пакета сервера. После 2³²−1 — снова 1:
// ноль не используется, маска З3 от нуля была бы нулевой (SPEC, 7.2).
func nextServerSeq(seq uint32) uint32 {
	if seq++; seq == 0 {
		seq = 1
	}
	return seq
}

// fromWireGuard — ответы WireGuard в сокет сессии → ДАННЫЕ клиенту.
func (s *Server) fromWireGuard(sess *serverSession) {
	buf := make([]byte, maxUDP)
	for {
		n, from, err := sess.wg.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return // сессию закрыли
			}
			s.log.Printf("сессия %08x: ошибка чтения от WireGuard: %v", sess.id, err)
			continue
		}
		// Сокет не подключён: принимаем только от WireGuard. Иначе кто угодно
		// на этой машине мог бы прислать сюда пакет, и сервер отправил бы его
		// клиенту.
		if unmap(from) != s.wgAddr {
			s.log.drop("сессия %08x: выброшен пакет от %s — принимаются только пакеты WireGuard %s", sess.id, from, s.wgAddr)
			continue
		}
		wg := buf[:n]
		sess.mu.Lock()
		sess.seq = nextServerSeq(sess.seq)
		slot := sess.send
		h := Header{Session: sess.id, Seq: sess.seq}
		pkt, err := SealData(sess.sub.keys.ServerToClient, h, slot.phase(), slot.rule, wg)
		addr := sess.addr
		sess.mu.Unlock()
		if err != nil {
			s.log.drop("сессия %08x: выброшен пакет от WireGuard: %v", sess.id, err)
			continue
		}
		if s.sendTo(pkt, addr, false) && s.log.verbose {
			h, _ := ParseHeader(pkt)
			s.log.Print(packetLine("◀", wg, pkt, h, slot))
		}
	}
}

func (s *Server) sendTo(pkt []byte, addr netip.AddrPort, control bool) bool {
	if _, err := s.listen.WriteToUDPAddrPort(pkt, addr); err != nil {
		s.log.drop("ошибка отправки на %s (%d байт): %v", addr, len(pkt), err)
		return false
	}
	s.log.toWire.Add(1)
	s.log.toWireBytes.Add(uint64(len(pkt)))
	if control {
		s.log.control.Add(1)
	}
	return true
}

// janitor раз в секунду удаляет молчащие сессии и перечитывает конфигурацию
// WireGuard, если файл изменился.
func (s *Server) janitor() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case now := <-t.C:
			s.mu.Lock()
			for _, sess := range s.sessions {
				sess.mu.Lock()
				idle, dead := now.Sub(sess.lastRecv), sess.dead
				sess.mu.Unlock()
				switch {
				case dead:
					s.closeSessionLocked(sess, "стороны разошлись, клиенту отправлен СБРОС")
				case idle > s.timeout:
					s.closeSessionLocked(sess, fmt.Sprintf("клиент молчал %v", idle.Round(time.Second)))
				}
			}
			for id, at := range s.lastReset {
				if now.Sub(at) > resetInterval {
					delete(s.lastReset, id)
				}
			}
			s.mu.Unlock()
			if err := s.reloadSubscribers(false); err != nil {
				s.log.drop("конфигурация WireGuard не перечитана, работаю со старой: %v", err)
			}
		}
	}
}

// closeSessionLocked удаляет сессию и закрывает её сокет; горутина сессии
// при этом завершится сама. why пустой — без записи в лог (остановка прокси).
func (s *Server) closeSessionLocked(sess *serverSession, why string) {
	delete(s.sessions, sess.id)
	sess.mu.Lock()
	if !sess.closed {
		sess.closed = true
		sess.wg.Close()
	}
	sess.mu.Unlock()
	if why != "" {
		s.log.Printf("сессия %08x закрыта: %s", sess.id, why)
	}
}

// reloadSubscribers читает абонентов из конфигурации WireGuard, если файл
// изменился (по времени изменения и размеру). first — первый запуск: тогда
// ошибка останавливает прокси, а потом просто остаётся старый список.
func (s *Server) reloadSubscribers(first bool) error {
	st, err := os.Stat(s.wgConfPath)
	if err != nil {
		return err
	}
	stamp := fmt.Sprintf("%d/%d", st.ModTime().UnixNano(), st.Size())
	s.mu.Lock()
	same := stamp == s.confStamp
	// Файл изменился: при первом запуске читаем сразу, а дальше — только если
	// он не менялся с прошлой проверки (секунду назад). Иначе можно прочитать
	// файл, который как раз дописывается, и потерять часть абонентов.
	settled := first || stamp == s.confSeen
	s.confSeen = stamp
	s.mu.Unlock()
	if same || !settled {
		return nil
	}

	conf, err := LoadWGConfig(s.wgConfPath)
	if err != nil {
		return err
	}
	var subs []*subscriber
	byPSK := map[string]string{}
	for _, p := range conf.Peers {
		if p.PresharedKey == nil {
			s.log.Printf("пир %s без PresharedKey — абонентом обёртки он быть не может", shortKey(p.PublicKey))
			continue
		}
		if other, dup := byPSK[string(p.PresharedKey)]; dup {
			s.log.Printf("внимание: у пиров %s и %s одинаковый PresharedKey — сервер их не различит", shortKey(other), shortKey(p.PublicKey))
		}
		byPSK[string(p.PresharedKey)] = p.PublicKey
		subs = append(subs, &subscriber{peer: p, keys: DeriveKeys(p.PresharedKey)})
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.subs, s.confStamp = subs, stamp
	// Сессии абонентов, которых больше нет или у которых сменился ключ, закрываем.
	current := map[string]*subscriber{}
	for _, sub := range subs {
		current[sub.peer.PublicKey] = sub
	}
	for _, sess := range s.sessions {
		if sub := current[sess.sub.peer.PublicKey]; sub == nil || string(sub.peer.PresharedKey) != string(sess.sub.peer.PresharedKey) {
			s.closeSessionLocked(sess, "абонента больше нет в конфигурации WireGuard или у него сменился ключ")
		}
	}
	names := make([]string, len(subs))
	for i, sub := range subs {
		names[i] = sub.String()
	}
	verb := "перечитана"
	if first {
		verb = "прочитана"
	}
	s.log.Printf("конфигурация WireGuard %s %s: абонентов %d: %s", s.wgConfPath, verb, len(subs), strings.Join(names, ", "))
	return nil
}
