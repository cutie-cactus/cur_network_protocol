// session_test.go — поведение клиента и сервера вместе, на настоящих UDP-сокетах
// в 127.0.0.1: несколько абонентов, согласование и смена правила, потери,
// СБРОС, смена адреса, повтор, мусор, новый абонент без перезапуска (SPEC, раздел 7).
//
// Схема теста:
//
//	«WireGuard» клиента ─▶ клиент-прокси ─▶ [посредник] ─▶ сервер-прокси ─▶ эхо-«WireGuard»
//
// Эхо-«WireGuard» отвечает на каждый пакет пакетом данных с тем же содержимым.
// Посредник умеет терять пакеты, сменить свой адрес (клиент «переехал») и
// повторить записанный пакет со своего адреса.
package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// syncBuffer — буфер лога, в который можно писать из нескольких горутин.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newTestLogger(t *testing.T, prefix string) (*logger, *syncBuffer) {
	buf := &syncBuffer{}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("лог %s:\n%s", prefix, buf)
		}
	})
	return &logger{Logger: log.New(buf, prefix+" ", log.Lmicroseconds)}, buf
}

func listenLocal(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func addrOf(c *net.UDPConn) netip.AddrPort { return unmap(c.LocalAddr().(*net.UDPAddr).AddrPort()) }

// waitFor ждёт выполнения условия до timeout.
func waitFor(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("не дождались: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ---- эхо-«WireGuard» ----

type echoWG struct {
	conn    *net.UDPConn
	mu      sync.Mutex
	sources map[netip.AddrPort]int // с каких адресов приходили пакеты и сколько
}

func startEchoWG(t *testing.T) *echoWG {
	e := &echoWG{conn: listenLocal(t), sources: map[netip.AddrPort]int{}}
	t.Cleanup(func() { e.conn.Close() })
	go func() {
		buf := make([]byte, maxUDP)
		for {
			n, from, err := e.conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			e.mu.Lock()
			e.sources[from]++
			e.mu.Unlock()
			reply := append([]byte{4, 0, 0, 0}, buf[4:n]...)
			e.conn.WriteToUDPAddrPort(reply, from)
		}
	}()
	return e
}

func (e *echoWG) sourceCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.sources)
}

// ---- конфигурация WireGuard сервера ----

type testPeer struct {
	pub string
	psk []byte
}

func newPeer(n byte) testPeer {
	return testPeer{
		pub: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{n}, 32)),
		psk: bytes.Repeat([]byte{n + 100}, 32),
	}
}

func writeWGConf(t *testing.T, path string, port uint16, peers ...testPeer) {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nListenPort = %d\n", base64.StdEncoding.EncodeToString(make([]byte, 32)), port)
	for i, p := range peers {
		fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 10.100.0.%d/32\n",
			p.pub, base64.StdEncoding.EncodeToString(p.psk), i+1)
	}
	// Пишем во временный файл и переименовываем: сервер не увидит файл наполовину.
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

// ---- сервер и клиент ----

var testRule0 = Rule{HeaderRange, JunkRandom, false}

// TestMain укорачивает время приёма старого правила: пока оно идёт, клиент
// новую смену не предлагает, и с настоящими 3 с тесты смены шли бы долго.
func TestMain(m *testing.M) {
	oldRuleGrace = 300 * time.Millisecond
	os.Exit(m.Run())
}

type testServer struct {
	*Server
	addr netip.AddrPort
	log  *syncBuffer
	done chan struct{}
}

func startServer(t *testing.T, conn *net.UDPConn, wgAddr netip.AddrPort, wgConf string, allow allowSet) *testServer {
	t.Helper()
	l, buf := newTestLogger(t, "[server]")
	s, err := NewServer(conn, wgAddr, wgConf, testRule0, allow, 180*time.Second, nil, l)
	if err != nil {
		t.Fatal(err)
	}
	ts := &testServer{Server: s, addr: addrOf(conn), log: buf, done: make(chan struct{})}
	go func() { s.Run(); close(ts.done) }()
	t.Cleanup(ts.stop)
	return ts
}

func (ts *testServer) stop() {
	ts.Close()
	<-ts.done
}

func (ts *testServer) sessionCount() int {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return len(ts.sessions)
}

type testClient struct {
	*Client
	wg     *net.UDPConn // «WireGuard» клиента
	listen netip.AddrPort
	log    *syncBuffer
}

func startClient(t *testing.T, server netip.AddrPort, psk []byte, every time.Duration) *testClient {
	t.Helper()
	l, buf := newTestLogger(t, "[client]")
	wgConn := listenLocal(t)
	srvConn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(wgConn, srvConn, server, DeriveKeys(psk), testRule0, every, nil, l)
	done := make(chan struct{})
	go func() { c.Run(); close(done) }()
	tc := &testClient{Client: c, wg: listenLocal(t), listen: addrOf(wgConn), log: buf}
	t.Cleanup(func() { c.Close(); <-done; tc.wg.Close() })
	return tc
}

// exchange: «WireGuard» клиента шлёт пакет данных и ждёт эхо. Возвращает
// false, если ответа нет за timeout.
func (tc *testClient) exchange(t *testing.T, payload string, timeout time.Duration) bool {
	t.Helper()
	pkt := append([]byte{4, 0, 0, 0}, payload...)
	if _, err := tc.wg.WriteToUDPAddrPort(pkt, tc.listen); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, maxUDP)
	deadline := time.Now().Add(timeout)
	for {
		tc.wg.SetReadDeadline(deadline)
		n, _, err := tc.wg.ReadFromUDPAddrPort(buf)
		if err != nil {
			return false
		}
		if bytes.Equal(buf[:n], pkt) {
			return true
		}
		// Опоздавший ответ на прошлый пакет — пропускаем.
	}
}

// mustExchange — обмен должен пройти (с несколькими попытками: первый пакет
// сессии может уйти раньше, чем сервер её заведёт, — как и у WireGuard).
func (tc *testClient) mustExchange(t *testing.T, payload string) {
	t.Helper()
	for range 5 {
		if tc.exchange(t, payload, 500*time.Millisecond) {
			return
		}
	}
	t.Fatalf("обмен %q не прошёл", payload)
}

func (tc *testClient) state() (session uint32, send uint8, pending bool) {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if tc.s == nil {
		return 0, 0, false
	}
	return tc.s.id, tc.s.send.num, tc.s.pending != nil
}

// ---- посредник ----

// middlebox пересылает пакеты между клиентом и сервером. Клиент считает
// посредника сервером. drop решает, потерять ли пакет (toServer — направление).
type middlebox struct {
	t      *testing.T
	front  *net.UDPConn // сюда шлёт клиент
	server netip.AddrPort

	mu       sync.Mutex
	back     *net.UDPConn // отсюда пакеты идут серверу; сменить — «переезд»
	client   netip.AddrPort
	drop     func(toServer bool, h Header) bool
	recorded [][]byte // пакеты клиента → сервер
}

func startMiddlebox(t *testing.T, server netip.AddrPort) *middlebox {
	m := &middlebox{t: t, front: listenLocal(t), server: server}
	t.Cleanup(func() {
		m.front.Close()
		m.mu.Lock()
		m.back.Close()
		m.mu.Unlock()
	})
	m.roam()
	go func() {
		buf := make([]byte, maxUDP)
		for {
			n, from, err := m.front.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			pkt := bytes.Clone(buf[:n])
			h, _ := ParseHeader(pkt)
			m.mu.Lock()
			m.client = from
			m.recorded = append(m.recorded, pkt)
			back, lose := m.back, m.drop != nil && m.drop(true, h)
			m.mu.Unlock()
			if !lose {
				back.WriteToUDPAddrPort(pkt, m.server)
			}
		}
	}()
	return m
}

// roam открывает новый сокет к серверу: для сервера клиент сменил адрес.
func (m *middlebox) roam() {
	back := listenLocal(m.t)
	m.mu.Lock()
	old := m.back
	m.back = back
	m.mu.Unlock()
	if old != nil {
		old.Close()
	}
	go func() {
		buf := make([]byte, maxUDP)
		for {
			n, _, err := back.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			h, _ := ParseHeader(buf[:n])
			m.mu.Lock()
			client, lose := m.client, m.drop != nil && m.drop(false, h)
			m.mu.Unlock()
			if !lose {
				m.front.WriteToUDPAddrPort(buf[:n], client)
			}
		}
	}()
}

func (m *middlebox) setDrop(f func(toServer bool, h Header) bool) {
	m.mu.Lock()
	m.drop = f
	m.mu.Unlock()
}

func (m *middlebox) addr() netip.AddrPort { return addrOf(m.front) }

// ---- общий стенд для тестов ----

type bench struct {
	echo   *echoWG
	wgConf string
	srv    *testServer
	peers  []testPeer
}

func newBench(t *testing.T, allow allowSet, peers ...testPeer) *bench {
	b := &bench{echo: startEchoWG(t), wgConf: filepath.Join(t.TempDir(), "wg1.conf"), peers: peers}
	writeWGConf(t, b.wgConf, addrOf(b.echo.conn).Port(), peers...)
	b.srv = startServer(t, listenLocal(t), addrOf(b.echo.conn), b.wgConf, allow)
	return b
}

// ---- тесты ----

// Два абонента одновременно: у каждого своя сессия и свой сокет к WireGuard.
func TestTwoSubscribers(t *testing.T) {
	a, c := newPeer(1), newPeer(2)
	b := newBench(t, allowAll(), a, c)
	ca := startClient(t, b.srv.addr, a.psk, time.Hour)
	cc := startClient(t, b.srv.addr, c.psk, time.Hour)
	for i := range 20 {
		ca.mustExchange(t, fmt.Sprintf("A-%d", i))
		cc.mustExchange(t, fmt.Sprintf("C-%d", i))
	}
	if n := b.srv.sessionCount(); n != 2 {
		t.Fatalf("сессий на сервере %d, ожидалось 2", n)
	}
	if n := b.echo.sourceCount(); n != 2 {
		t.Fatalf("WireGuard видит %d адресов, ожидалось 2 (свой сокет на сессию)", n)
	}
	// Первая смена правила прошла у обоих: сразу после начала сессии.
	for _, tc := range []*testClient{ca, cc} {
		waitFor(t, "первая смена правила", 3*time.Second, func() bool { _, send, _ := tc.state(); return send >= 1 })
	}
	ida, _, _ := ca.state()
	idc, _, _ := cc.state()
	if ida == idc {
		t.Fatal("у двух абонентов один номер сессии")
	}
}

// Правило меняется по таймеру, а данные идут без потерь (смена не рвёт поток).
func TestPeriodicRuleChange(t *testing.T) {
	a := newPeer(1)
	b := newBench(t, allowAll(), a)
	tc := startClient(t, b.srv.addr, a.psk, 200*time.Millisecond)
	tc.mustExchange(t, "start")
	deadline := time.Now().Add(3 * time.Second)
	lost := 0
	for i := 0; time.Now().Before(deadline); i++ {
		if !tc.exchange(t, fmt.Sprintf("p-%d", i), 300*time.Millisecond) {
			lost++
		}
		time.Sleep(20 * time.Millisecond)
	}
	_, send, _ := tc.state()
	if send < 5 {
		t.Fatalf("за 3 с при интервале 200 мс правило сменилось только до №%d", send)
	}
	if lost > 0 {
		t.Fatalf("при смене правил потеряно %d обменов", lost)
	}
}

// ChangeNow (SIGUSR1) меняет правило сразу.
func TestChangeNow(t *testing.T) {
	a := newPeer(1)
	b := newBench(t, allowAll(), a)
	tc := startClient(t, b.srv.addr, a.psk, time.Hour)
	tc.mustExchange(t, "x")
	waitFor(t, "правило 1", 2*time.Second, func() bool { _, s, p := tc.state(); return s == 1 && !p })
	tc.ChangeNow()
	waitFor(t, "правило 2", 2*time.Second, func() bool { _, s, _ := tc.state(); return s == 2 })
	tc.mustExchange(t, "y")
}

// Потерялись первая СМЕНА и первое ПРИНЯТО: клиент повторяет СМЕНУ, а сервер,
// уже перешедший на новое правило, подтверждает его данными (SPEC, 7.3).
func TestLostChangeAndAccept(t *testing.T) {
	a := newPeer(1)
	b := newBench(t, allowAll(), a)
	m := startMiddlebox(t, b.srv.addr)
	var lostChange, lostAccept atomic.Int32
	m.setDrop(func(toServer bool, h Header) bool {
		if toServer && h.Type == TypeChange && lostChange.Add(1) == 1 {
			return true // первая СМЕНА
		}
		if !toServer && h.Type == TypeAccept {
			lostAccept.Add(1)
			return true // все ПРИНЯТО
		}
		return false
	})
	tc := startClient(t, m.addr(), a.psk, time.Hour)
	tc.mustExchange(t, "x")
	// Сервер принял повторную СМЕНУ и шлёт ответы по правилу 1 — клиент
	// понимает это как подтверждение.
	waitFor(t, "переход на правило 1 без ПРИНЯТО", 4*time.Second, func() bool {
		tc.exchange(t, "ping", 200*time.Millisecond)
		_, s, p := tc.state()
		return s == 1 && !p
	})
	if lostAccept.Load() == 0 {
		t.Fatal("ПРИНЯТО не терялось — тест ничего не проверил")
	}
	if !strings.Contains(tc.log.String(), "повторяю") || !strings.Contains(tc.log.String(), "первые ДАННЫЕ сервера") {
		t.Fatal("в логе клиента нет повтора СМЕНЫ или неявного подтверждения")
	}
}

// Сервер разрешает только const и range без реверса с мусором fixed или random —
// 3 правила из 17 возможных предложений. Остальные получают ОТКАЗ, клиент остаётся
// на прежнем правиле, данные идут; в итоге принимается разрешённое правило.
func TestReject(t *testing.T) {
	a := newPeer(1)
	allow, _ := parseAllow("const range fixed random")
	b := newBench(t, allow, a)
	tc := startClient(t, b.srv.addr, a.psk, 100*time.Millisecond)
	tc.mustExchange(t, "x")
	waitFor(t, "ОТКАЗ", 5*time.Second, func() bool {
		tc.exchange(t, "y", 200*time.Millisecond)
		return strings.Contains(tc.log.String(), "сервер отказал")
	})
	// Принятые правила — только из разрешённых.
	waitFor(t, "принятое правило", 5*time.Second, func() bool {
		tc.exchange(t, "z", 200*time.Millisecond)
		tc.mu.Lock()
		defer tc.mu.Unlock()
		return tc.s.send.num > 0
	})
	tc.mu.Lock()
	r := tc.s.send.rule
	tc.mu.Unlock()
	if !allow.Allows(r) {
		t.Fatalf("действует запрещённое правило %v", r)
	}
	tc.mustExchange(t, "after")
}

// Сервер перезапущен и сессий не помнит: на пакет старой сессии он отвечает
// СБРОС, клиент начинает новую сессию, обмен продолжается (SPEC, 7.4).
func TestServerRestartReset(t *testing.T) {
	a := newPeer(1)
	b := newBench(t, allowAll(), a)
	tc := startClient(t, b.srv.addr, a.psk, time.Hour)
	tc.mustExchange(t, "before")
	waitFor(t, "правило 1", 2*time.Second, func() bool { _, s, _ := tc.state(); return s == 1 })
	oldID, _, _ := tc.state()

	addr := b.srv.addr
	b.srv.stop()
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		t.Fatal(err)
	}
	srv2 := startServer(t, conn, addrOf(b.echo.conn), b.wgConf, allowAll())

	tc.mustExchange(t, "after")
	newID, _, _ := tc.state()
	if newID == oldID {
		t.Fatal("клиент не начал новую сессию")
	}
	if !strings.Contains(srv2.log.String(), "отвечаю СБРОС") || !strings.Contains(tc.log.String(), "СБРОС") {
		t.Fatal("в логах нет СБРОСА")
	}
}

// Клиент сменил адрес: сервер находит сессию по номеру и шлёт ответы на новый
// адрес. Записанный старый пакет, повторённый с чужого адреса, адрес не меняет.
func TestRoamingAndReplay(t *testing.T) {
	a := newPeer(1)
	b := newBench(t, allowAll(), a)
	m := startMiddlebox(t, b.srv.addr)
	tc := startClient(t, m.addr(), a.psk, time.Hour)
	tc.mustExchange(t, "x")

	m.roam()
	tc.mustExchange(t, "after-roam")
	if !strings.Contains(b.srv.log.String(), "клиент сменил адрес") {
		t.Fatal("сервер не заметил смену адреса")
	}

	// Повтор: старый записанный пакет со стороннего сокета.
	m.mu.Lock()
	old := m.recorded[0]
	m.mu.Unlock()
	attacker := listenLocal(t)
	defer attacker.Close()
	attacker.WriteToUDPAddrPort(old, b.srv.addr)
	waitFor(t, "повтор выброшен", 2*time.Second, func() bool { return strings.Contains(b.srv.log.String(), "выброшен повтор") })
	tc.mustExchange(t, "after-replay") // ответы по-прежнему идут клиенту
}

// Мусор и пакеты с чужим ключом сервер выбрасывает и ничего не отвечает.
func TestGarbageGetsNoAnswer(t *testing.T) {
	a := newPeer(1)
	b := newBench(t, allowAll(), a)
	probe := listenLocal(t)
	defer probe.Close()
	stranger := DeriveKeys(bytes.Repeat([]byte{9}, 32))
	probes := [][]byte{
		[]byte("hello"),
		bytes.Repeat([]byte{0x30}, 100),
		SealControl(stranger.ClientToServer.AEAD, Header{Type: TypeChange, Session: 7, Seq: 1}, EncodeRule(1, testRule0), changeMinJunk, MaxJunk),
	}
	for _, p := range probes {
		probe.WriteToUDPAddrPort(p, b.srv.addr)
	}
	probe.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if n, _, err := probe.ReadFromUDPAddrPort(make([]byte, 100)); err == nil {
		t.Fatalf("сервер ответил на мусор (%d байт)", n)
	}
	if b.srv.sessionCount() != 0 {
		t.Fatal("мусор завёл сессию")
	}
}

// Новый пир в конфигурации WireGuard становится абонентом без перезапуска
// прокси; удалённый — теряет сессию.
func TestSubscriberAddedAndRemoved(t *testing.T) {
	a, c := newPeer(1), newPeer(2)
	b := newBench(t, allowAll(), a)
	cc := startClient(t, b.srv.addr, c.psk, time.Hour)
	if cc.exchange(t, "too-early", 300*time.Millisecond) {
		t.Fatal("абонент, которого нет в конфигурации, прошёл")
	}
	// mtime у файлов может совпасть в пределах одной секунды на некоторых ФС —
	// размер другой, это тоже заметно.
	writeWGConf(t, b.wgConf, addrOf(b.echo.conn).Port(), a, c)
	waitFor(t, "новый абонент", 4*time.Second, func() bool { return cc.exchange(t, "now", 300*time.Millisecond) })

	writeWGConf(t, b.wgConf, addrOf(b.echo.conn).Port(), a)
	waitFor(t, "сессия удалённого абонента закрыта", 4*time.Second, func() bool { return b.srv.sessionCount() == 0 })
}

// Номер новой сессии совпал с номером чужой: сервер отвечает СБРОС тому, чей
// пакет, и не трогает чужую сессию (SPEC, 7.7).
func TestSessionIDCollision(t *testing.T) {
	a, c := newPeer(1), newPeer(2)
	b := newBench(t, allowAll(), a, c)
	ka, kc := DeriveKeys(a.psk), DeriveKeys(c.psk)
	sa, sc := listenLocal(t), listenLocal(t)
	defer sa.Close()
	defer sc.Close()

	start := func(k Keys) []byte {
		p, _ := SealData(k.ClientToServer, Header{Session: 0xABCD, Seq: 1}, 0, testRule0, wgPacket(1, 148))
		return p
	}
	sa.WriteToUDPAddrPort(start(ka), b.srv.addr)
	waitFor(t, "сессия A", time.Second, func() bool { return b.srv.sessionCount() == 1 })
	sc.WriteToUDPAddrPort(start(kc), b.srv.addr)

	buf := make([]byte, maxUDP)
	sc.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := sc.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatal("C не получил СБРОС")
	}
	h, err := ParseHeader(buf[:n])
	if _, aerr := OpenAEAD(kc.ServerToClient.AEAD, buf[:n], nil); err != nil || h.Type != TypeReset || aerr != nil {
		t.Fatalf("C получил не СБРОС своим ключом: %+v %v", h, err)
	}
	b.srv.mu.Lock()
	owner := b.srv.sessions[0xABCD].sub.peer.PublicKey
	b.srv.mu.Unlock()
	if owner != a.pub {
		t.Fatal("сессию отобрали у A")
	}
}

// Пакет, который не является WireGuard, клиент не пересылает.
func TestClientDropsNonWireGuard(t *testing.T) {
	a := newPeer(1)
	b := newBench(t, allowAll(), a)
	tc := startClient(t, b.srv.addr, a.psk, time.Hour)
	tc.wg.WriteToUDPAddrPort([]byte("not wireguard"), tc.listen)
	time.Sleep(200 * time.Millisecond)
	if id, _, _ := tc.state(); id != 0 {
		t.Fatal("не-WireGuard начал сессию")
	}
}

// sessionState — правило отправки сервера в сессии (для проверок).
func (ts *testServer) sendRule(id uint32) uint8 {
	ts.mu.Lock()
	sess := ts.sessions[id]
	ts.mu.Unlock()
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.send.num
}

// Записанная СМЕНА, повторённая с адреса клиента, не переключает сервер на
// старое правило: её номер пакета не новее последней обработанной СМЕНЫ (Р-31).
func TestReplayedChangeIgnored(t *testing.T) {
	a := newPeer(1)
	b := newBench(t, allowAll(), a)
	m := startMiddlebox(t, b.srv.addr)
	tc := startClient(t, m.addr(), a.psk, time.Hour)
	tc.mustExchange(t, "x")
	waitFor(t, "правило 1", 2*time.Second, func() bool { _, s, p := tc.state(); return s == 1 && !p })
	tc.ChangeNow()
	waitFor(t, "правило 2", 2*time.Second, func() bool { _, s, p := tc.state(); return s == 2 && !p })
	tc.mustExchange(t, "y")

	// Первая СМЕНА сессии (на правило 1) — повторяем её с того же адреса.
	var old []byte
	m.mu.Lock()
	for _, p := range m.recorded {
		if h, _ := ParseHeader(p); h.Type == TypeChange { // первая СМЕНА сессии — на правило 1
			old = p
			break
		}
	}
	back := m.back
	m.mu.Unlock()
	back.WriteToUDPAddrPort(old, b.srv.addr)

	waitFor(t, "повтор выброшен", 2*time.Second, func() bool { return strings.Contains(b.srv.log.String(), "повтор СМЕНЫ") })
	id, _, _ := tc.state()
	if r := b.srv.sendRule(id); r != 2 {
		t.Fatalf("после повтора старой СМЕНЫ сервер шлёт по правилу №%d", r)
	}
	for i := range 5 {
		tc.mustExchange(t, fmt.Sprintf("after-%d", i))
	}
}

// startPacket — первый пакет сессии id абонента k (ДАННЫЕ по правилу 0), как
// будто записанный когда-то и повторённый.
func startPacket(k Keys, id uint32) []byte {
	p, _ := SealData(k.ClientToServer, Header{Session: id, Seq: 1}, 0, testRule0, wgPacket(1, 148))
	return p
}

// Повторы записанных первых пакетов заводят не больше 8 сессий на абонента и не
// вытесняют работающую сессию; вытесняется только давно молчащая (Р-31).
func TestSessionsPerSubscriberLimit(t *testing.T) {
	a := newPeer(1)
	b := newBench(t, allowAll(), a)
	tc := startClient(t, b.srv.addr, a.psk, time.Hour)
	tc.mustExchange(t, "live")
	live, _, _ := tc.state()

	attacker := listenLocal(t)
	defer attacker.Close()
	k := DeriveKeys(a.psk)
	for id := uint32(1); id <= 20; id++ {
		attacker.WriteToUDPAddrPort(startPacket(k, id), b.srv.addr)
	}
	waitFor(t, "8 сессий", time.Second, func() bool { return b.srv.sessionCount() == maxSessionsPerSubscriber })
	time.Sleep(100 * time.Millisecond)
	if n := b.srv.sessionCount(); n != maxSessionsPerSubscriber {
		t.Fatalf("сессий %d, предел %d", n, maxSessionsPerSubscriber)
	}
	tc.mustExchange(t, "still-live")

	// Подделанные сессии «состарились»: следующая новая вытесняет одну из них,
	// а живую — нет.
	b.srv.mu.Lock()
	for id, sess := range b.srv.sessions {
		if id != live {
			sess.mu.Lock()
			sess.lastRecv = time.Now().Add(-2 * clientIdleTimeout)
			sess.mu.Unlock()
		}
	}
	b.srv.mu.Unlock()
	attacker.WriteToUDPAddrPort(startPacket(k, 100), b.srv.addr)
	waitFor(t, "вытеснение", time.Second, func() bool { return strings.Contains(b.srv.log.String(), "вытеснена") })
	b.srv.mu.Lock()
	_, liveKept := b.srv.sessions[live]
	_, newMade := b.srv.sessions[100]
	b.srv.mu.Unlock()
	if !liveKept || !newMade {
		t.Fatalf("живая сессия осталась: %v, новая заведена: %v", liveKept, newMade)
	}
	tc.mustExchange(t, "after-evict")
}

// СБРОС не длиннее пакета, на который отвечает, и на один номер сессии — не
// чаще раза в секунду (Р-31).
func TestResetLimited(t *testing.T) {
	a := newPeer(1)
	b := newBench(t, allowAll(), a)
	k := DeriveKeys(a.psk)
	sock := listenLocal(t)
	defer sock.Close()
	// Самый короткий подлинный пакет незнакомой сессии: СМЕНА без мусора, 56 байт.
	req := SealControl(k.ClientToServer.AEAD, Header{Type: TypeChange, Session: 0x5555, Seq: 9}, EncodeRule(5, testRule0), 0, 0)
	buf := make([]byte, maxUDP)
	for i := range 3 {
		sock.WriteToUDPAddrPort(req, b.srv.addr)
		sock.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, _, err := sock.ReadFromUDPAddrPort(buf)
		if i == 0 {
			if err != nil {
				t.Fatal("нет СБРОСА")
			}
			h, perr := ParseHeader(buf[:n])
			if _, aerr := OpenAEAD(k.ServerToClient.AEAD, buf[:n], nil); perr != nil || h.Type != TypeReset || aerr != nil {
				t.Fatalf("ответ не СБРОС: %+v %v", h, perr)
			}
			if n > len(req) {
				t.Fatalf("СБРОС %d байт длиннее запроса %d", n, len(req))
			}
		} else if err == nil {
			t.Fatalf("повтор №%d в ту же секунду снова получил СБРОС", i)
		}
	}
}

// Шифр у каждого пакета (Р-37): обмен идёт, а на проводе нет ни содержимого
// пакета WireGuard, ни его перевёрнутой копии — ни в одном пакете.
func TestContentHiddenOnWire(t *testing.T) {
	saved := testRule0
	testRule0 = Rule{HeaderMask, JunkAlign, true}
	defer func() { testRule0 = saved }()
	a := newPeer(1)
	b := newBench(t, allowAll(), a)
	m := startMiddlebox(t, b.srv.addr)
	tc := startClient(t, m.addr(), a.psk, time.Hour)
	const secret = "очень-секретное-содержимое"
	tc.mustExchange(t, secret)

	m.mu.Lock()
	defer m.mu.Unlock()
	rev := []byte(secret)
	reverse(rev)
	h, _ := ParseHeader(m.recorded[0])
	if h.Type != TypeData || h.Phase != 0 || len(m.recorded[0])%64 != 0 {
		t.Fatalf("первый пакет: %+v, %d байт", h, len(m.recorded[0]))
	}
	for i, pkt := range m.recorded {
		if bytes.Contains(pkt, []byte(secret)) || bytes.Contains(pkt, rev) {
			t.Fatalf("пакет %d: содержимое пакета WireGuard видно на проводе", i)
		}
	}
}

// Фаза в пакетах ДАННЫЕ чередуется со сменой правила, а номера правила в
// пакете нет (Р-33): правило 1 — фаза 1, правило 2 — фаза 0.
func TestPhaseBit(t *testing.T) {
	a := newPeer(1)
	b := newBench(t, allowAll(), a)
	m := startMiddlebox(t, b.srv.addr)
	tc := startClient(t, m.addr(), a.psk, time.Hour)
	tc.mustExchange(t, "x")
	waitFor(t, "правило 1", 2*time.Second, func() bool { _, s, p := tc.state(); return s == 1 && !p })
	lastPhase := func() uint8 {
		m.mu.Lock()
		defer m.mu.Unlock()
		for i := len(m.recorded) - 1; i >= 0; i-- {
			if h, _ := ParseHeader(m.recorded[i]); h.Type == TypeData {
				return h.Phase
			}
		}
		return 9
	}
	tc.mustExchange(t, "on-rule-1")
	if p := lastPhase(); p != 1 {
		t.Fatalf("по правилу 1 фаза %d", p)
	}
	tc.ChangeNow()
	waitFor(t, "правило 2", 2*time.Second, func() bool { _, s, p := tc.state(); return s == 2 && !p })
	tc.mustExchange(t, "on-rule-2")
	if p := lastPhase(); p != 0 {
		t.Fatalf("по правилу 2 фаза %d", p)
	}
}

// Пока старое правило ещё принимается, новую смену клиент не предлагает:
// команда откладывается до конца окна (Р-33).
func TestChangeDeferredDuringGrace(t *testing.T) {
	a := newPeer(1)
	b := newBench(t, allowAll(), a)
	tc := startClient(t, b.srv.addr, a.psk, time.Hour)
	tc.mustExchange(t, "x")
	waitFor(t, "правило 1", 2*time.Second, func() bool { _, s, p := tc.state(); return s == 1 && !p })
	switched := time.Now()
	tc.ChangeNow()
	waitFor(t, "отложенная смена", 2*time.Second, func() bool { return strings.Contains(tc.log.String(), "сменю правило через") })
	waitFor(t, "правило 2", 3*time.Second, func() bool { _, s, p := tc.state(); return s == 2 && !p })
	if time.Since(switched) < oldRuleGrace/2 {
		t.Fatal("смена прошла раньше, чем закончилось окно старого правила")
	}
	tc.mustExchange(t, "y")
}

// Стороны разошлись в номерах правил: сервер отвечает на СМЕНУ СБРОСОМ,
// клиент начинает новую сессию, обмен продолжается.
func TestDivergenceReset(t *testing.T) {
	a := newPeer(1)
	b := newBench(t, allowAll(), a)
	tc := startClient(t, b.srv.addr, a.psk, time.Hour)
	tc.mustExchange(t, "x")
	waitFor(t, "правило 1", 2*time.Second, func() bool { _, s, p := tc.state(); return s == 1 && !p })
	time.Sleep(oldRuleGrace + 50*time.Millisecond)
	oldID, _, _ := tc.state()
	tc.mu.Lock()
	tc.s.send.num += 4 // клиент «потерял нить»: следующая СМЕНА будет на №6, а сервер ждёт №2
	tc.mu.Unlock()
	tc.ChangeNow()
	waitFor(t, "новая сессия", 3*time.Second, func() bool { id, _, _ := tc.state(); return id != oldID })
	if !strings.Contains(b.srv.log.String(), "стороны разошлись") {
		t.Fatal("сервер не заметил расхождения")
	}
	tc.mustExchange(t, "after")
}

// Сервер перезапущен, а клиент давно сидит на правиле 0 (сервер отказывал в
// других). Перезапущенный сервер заводит сессию по СМЕНЕ на правило 1, и номера
// его пакетов начинаются заново — меньше тех, что клиент видел от прежнего
// сервера. ПРИНЯТО всё равно засчитывается: в нём номер пакета СМЕНЫ (Р-36).
func TestAcceptAfterServerRestart(t *testing.T) {
	a := newPeer(1)
	only0, _ := parseAllow("range random") // разрешено только правило 0
	b := newBench(t, only0, a)
	tc := startClient(t, b.srv.addr, a.psk, time.Hour)
	for i := range 20 { // набираем номера пакетов сервера
		tc.mustExchange(t, fmt.Sprintf("x%d", i))
	}
	waitFor(t, "ОТКАЗ", 3*time.Second, func() bool { return strings.Contains(tc.log.String(), "сервер отказал") })
	id, send, _ := tc.state()
	if send != 0 {
		t.Fatalf("клиент на правиле %d, ожидалось 0", send)
	}

	addr := b.srv.addr
	b.srv.stop()
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		t.Fatal(err)
	}
	startServer(t, conn, addrOf(b.echo.conn), b.wgConf, allowAll())

	tc.ChangeNow() // первым до нового сервера дойдёт СМЕНА на правило 1 — она и заведёт сессию
	waitFor(t, "правило 1 по ПРИНЯТО нового сервера", 3*time.Second, func() bool {
		id2, s, p := tc.state()
		return id2 == id && s == 1 && !p
	})
	tc.mustExchange(t, "after")
}

// Повтор старого пакета той фазы, что у нового правила (n−2 и n), с адреса
// клиента не засчитывается как переход клиента: иначе старое правило перестало
// бы приниматься, и живые ДАННЫЕ клиента по нему получили бы ложный СБРОС (Р-36).
func TestOldPhaseReplayDoesNotConfirm(t *testing.T) {
	a := newPeer(1)
	b := newBench(t, allowAll(), a)
	m := startMiddlebox(t, b.srv.addr)
	tc := startClient(t, m.addr(), a.psk, time.Hour)
	tc.mustExchange(t, "x") // ДАННЫЕ №1 по правилу 0 (фаза 0), СМЕНА на правило 1
	waitFor(t, "правило 1", 2*time.Second, func() bool { _, s, p := tc.state(); return s == 1 && !p })
	time.Sleep(oldRuleGrace + 50*time.Millisecond)

	// Смена на правило 2 (фаза 0), но ни ПРИНЯТО, ни ДАННЫЕ сервера до клиента
	// не доходят: клиент остаётся на правиле 1 с предложенным 2.
	m.setDrop(func(toServer bool, h Header) bool { return !toServer })
	tc.ChangeNow()
	waitFor(t, "сервер принял правило 2", 2*time.Second, func() bool { return strings.Contains(b.srv.log.String(), "ПРИНЯТО правило №2") })

	// Повтор записанного ДАННЫЕ №1 (фаза 0) с адреса клиента.
	m.mu.Lock()
	first, back := m.recorded[0], m.back
	m.mu.Unlock()
	back.WriteToUDPAddrPort(first, b.srv.addr)
	time.Sleep(oldRuleGrace + 100*time.Millisecond)

	m.setDrop(nil)
	tc.mustExchange(t, "after") // свежие ДАННЫЕ по правилу 1 — сервер их ещё принимает
	if strings.Contains(b.srv.log.String(), "фаза не подходит") {
		t.Fatal("повтор старого пакета засчитан как переход, живой клиент получил СБРОС")
	}
}

// Ответ на СМЕНУ не длиннее её самой: повтором записанной СМЕНЫ с чужим
// адресом нельзя получить усиление (Р-36).
func TestAnswerNotLongerThanChange(t *testing.T) {
	a := newPeer(1)
	b := newBench(t, allowAll(), a)
	k := DeriveKeys(a.psk)
	sock := listenLocal(t)
	defer sock.Close()
	// Самая короткая СМЕНА: мусора ровно 4 байта. Она же начинает сессию.
	req := SealControl(k.ClientToServer.AEAD, Header{Type: TypeChange, Session: 0x7777, Seq: 1},
		EncodeRule(1, Rule{HeaderConst, JunkFixed, false}), changeMinJunk, changeMinJunk)
	buf := make([]byte, maxUDP)
	for i := range 20 {
		if i > 0 {
			// Повтор с новым номером пакета — сервер ответит ПРИНЯТО ещё раз.
			req = SealControl(k.ClientToServer.AEAD, Header{Type: TypeChange, Session: 0x7777, Seq: uint32(i + 1)},
				EncodeRule(1, Rule{HeaderConst, JunkFixed, false}), changeMinJunk, changeMinJunk)
		}
		sock.WriteToUDPAddrPort(req, b.srv.addr)
		sock.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err := sock.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatal("нет ответа")
		}
		h, _ := ParseHeader(buf[:n])
		body, err := OpenAEAD(k.ServerToClient.AEAD, buf[:n], nil)
		if h.Type != TypeAccept || err != nil {
			t.Fatalf("ответ %v, %v", h.Type, err)
		}
		if _, _, echo, _ := DecodeAnswer(body); echo != uint32(i+1) {
			t.Fatalf("в ПРИНЯТО номер СМЕНЫ %d, ожидалось %d", echo, i+1)
		}
		if n > len(req) {
			t.Fatalf("ПРИНЯТО %d байт длиннее СМЕНЫ %d", n, len(req))
		}
	}
}
