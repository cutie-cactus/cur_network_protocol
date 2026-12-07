// relay_test.go — проверка реле целиком на 127.0.0.1, без root и без
// настоящего WireGuard: его роль играют обычные UDP-сокеты.
package main

import (
	"bytes"
	"crypto/rand"
	"log"
	"net"
	"testing"
	"time"
)

// testWriter направляет лог реле в вывод теста (виден при go test -v).
type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(string(bytes.TrimRight(p, "\n")))
	return len(p), nil
}

// loopback — адрес, на котором тесты открывают сокеты. Обычно 127.0.0.1;
// тест TestFullChainIPv6 на время подменяет его на ::1.
var loopback = net.IPv4(127, 0, 0, 1)

func udpListen(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: loopback}) // порт 0 = любой свободный
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func udpDial(t *testing.T, to net.Addr) *net.UDPConn {
	t.Helper()
	c, err := net.DialUDP("udp", nil, to.(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// startRelay запускает реле, пересылающее на upstream. Возвращает реле и
// адрес его слушающего сокета.
func startRelay(t *testing.T, listenIsPlain bool, upstream net.Addr, obfs *Obfuscator) (*Relay, net.Addr) {
	t.Helper()
	listen := udpListen(t)
	up := udpListen(t) // сокет upstream неподключённый, как в main.go (Р-20)
	r := NewRelay(listen, up, upstream.(*net.UDPAddr).AddrPort(), listenIsPlain, obfs, log.New(testWriter{t}, "", 0), true)
	done := make(chan struct{})
	go func() { r.Run(); close(done) }()
	t.Cleanup(func() { r.Close(); <-done }) // дождаться выхода, чтобы лог не писался после теста
	return r, listen.LocalAddr()
}

// readWithTimeout читает один пакет или валит тест через 2 секунды.
func readWithTimeout(t *testing.T, c *net.UDPConn) ([]byte, net.Addr) {
	t.Helper()
	buf := make([]byte, maxUDP)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := c.ReadFrom(buf)
	if err != nil {
		t.Fatalf("пакет не пришёл: %v", err)
	}
	return buf[:n], from
}

// Клиент-прокси: чистый пакет от WG уходит на провод упакованным,
// упакованный ответ с провода возвращается к WG чистым.
func TestClientRelay(t *testing.T) {
	obfs := mustObfuscator(t, testKey, 0, 63)
	wire := udpListen(t) // играет роль сервера-прокси, видит то, что «на проводе»
	_, clientAddr := startRelay(t, true, wire.LocalAddr(), obfs)
	wgClient := udpDial(t, clientAddr) // играет роль WireGuard-клиента

	initiation := fakeWG(148, 1)
	wgClient.Write(initiation)

	onWire, from := readWithTimeout(t, wire)
	if pad := len(onWire) - FixedOverhead - 148; pad < 0 || pad > 63 {
		t.Fatalf("на проводе %d байт: добивка %d вне [0, 63]", len(onWire), pad)
	}
	if bytes.Contains(onWire, initiation[:16]) {
		t.Fatal("на проводе виден исходный пакет WireGuard")
	}
	plain, _, err := obfs.Unwrap(onWire)
	if err != nil || !bytes.Equal(plain, initiation) {
		t.Fatalf("сервер не смог бы распаковать пакет: %v", err)
	}

	// Ответ «сервера» должен дойти до WG-клиента уже распакованным.
	response := fakeWG(92, 2)
	packed, _ := obfs.Wrap(response)
	wire.WriteTo(packed, from)
	got, _ := readWithTimeout(t, wgClient)
	if !bytes.Equal(got, response) {
		t.Fatal("WG-клиент получил не тот ответ")
	}
}

// Полная цепочка: WG-клиент → клиент-прокси → сервер-прокси → WG-сервер и
// обратно. Плюс обратный маппинг: если WG-клиент сменил порт, ответы идут
// на новый адрес.
func TestFullChain(t *testing.T) {
	obfs := mustObfuscator(t, testKey, 0, 63)
	wgServer := udpListen(t) // играет роль настоящего WireGuard-сервера
	_, serverAddr := startRelay(t, false, wgServer.LocalAddr(), obfs)
	_, clientAddr := startRelay(t, true, serverAddr, obfs)

	for i, wgClient := range []*net.UDPConn{udpDial(t, clientAddr), udpDial(t, clientAddr)} {
		req := fakeWG(148, 1)
		req[10] = byte(i) // чтобы пакеты разных «клиентов» отличались
		wgClient.Write(req)

		got, from := readWithTimeout(t, wgServer)
		if !bytes.Equal(got, req) {
			t.Fatalf("клиент %d: WG-сервер получил искажённый пакет", i)
		}
		resp := fakeWG(92, 2)
		resp[10] = byte(i)
		wgServer.WriteTo(resp, from) // отвечаем туда, откуда пришло — как WireGuard

		back, _ := readWithTimeout(t, wgClient)
		if !bytes.Equal(back, resp) {
			t.Fatalf("клиент %d: ответ не дошёл или искажён", i)
		}
	}
}

// Та же полная цепочка, но все сокеты — на IPv6 (::1). Код реле не зависит от
// версии IP: адреса хранятся как netip.AddrPort, а сокеты открывает пакет net.
// Стенд работает по IPv4, поэтому IPv6 проверяется здесь.
func TestFullChainIPv6(t *testing.T) {
	probe, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("на этой машине нет IPv6 на lo: %v", err)
	}
	probe.Close()
	loopback = net.IPv6loopback
	t.Cleanup(func() { loopback = net.IPv4(127, 0, 0, 1) })
	TestFullChain(t)
}

// Мусор (300 случайных байт — столько, сколько пробовал «преподаватель») и
// пакет с чужим ключом не пересылаются в WireGuard и не перехватывают адрес
// возврата: ответы туннеля продолжают идти настоящему клиенту.
func TestServerDropsGarbage(t *testing.T) {
	obfs := mustObfuscator(t, testKey, 0, 63)
	wgServer := udpListen(t)
	r, serverAddr := startRelay(t, false, wgServer.LocalAddr(), obfs)

	// Настоящий клиент-прокси отправил пакет — сервер запомнил его адрес.
	client := udpDial(t, serverAddr)
	good, _ := obfs.Wrap(fakeWG(148, 1))
	client.Write(good)
	_, wgFrom := readWithTimeout(t, wgServer)
	peerBefore := r.currentPeer()

	// Атакующий шлёт мусор и пакет, упакованный чужим ключом.
	attacker := udpDial(t, serverAddr)
	garbage := make([]byte, 300)
	rand.Read(garbage)
	attacker.Write(garbage)
	foreign, _ := mustObfuscator(t, randomKey(t), 0, 63).Wrap(fakeWG(148, 1))
	attacker.Write(foreign)

	wgServer.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, _, err := wgServer.ReadFrom(make([]byte, 2000)); err == nil {
		t.Fatalf("мусор дошёл до WireGuard (%d байт)", n)
	}
	if r.dropped.Load() != 2 || r.currentPeer() != peerBefore {
		t.Fatalf("ожидали 2 выброшенных пакета и прежнего собеседника, получили dropped=%d peer=%v",
			r.dropped.Load(), r.currentPeer())
	}

	// Ответ WireGuard уходит настоящему клиенту, а не атакующему.
	wgServer.WriteTo(fakeWG(92, 2), wgFrom)
	readWithTimeout(t, client)
	attacker.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := attacker.Read(make([]byte, 2000)); err == nil {
		t.Fatal("атакующий получил ответ туннеля")
	}
}

// Повтор перехваченного настоящего пакета с другого адреса: пакет подлинный
// (тег сходится), но его метка времени не свежее последней. Такой пакет не
// меняет адрес собеседника, не пересылается в WireGuard и считается
// выброшенным ровно один раз (Р-8).
func TestReplayDoesNotHijack(t *testing.T) {
	obfs := mustObfuscator(t, testKey, 0, 63)
	wgServer := udpListen(t)
	r, serverAddr := startRelay(t, false, wgServer.LocalAddr(), obfs)

	client := udpDial(t, serverAddr)
	captured, _ := obfs.Wrap(fakeWG(148, 1)) // этот пакет атакующий «подслушал»
	newer, _ := obfs.Wrap(fakeWG(128, 4))
	client.Write(captured)
	readWithTimeout(t, wgServer)
	client.Write(newer)
	readWithTimeout(t, wgServer)
	peerBefore := r.currentPeer()
	fwdBefore := r.fwdPackets.Load()

	attacker := udpDial(t, serverAddr)
	attacker.Write(captured) // повтор с чужого адреса
	wgServer.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, _, err := wgServer.ReadFrom(make([]byte, 2000)); err == nil {
		t.Fatalf("повтор с чужого адреса дошёл до WireGuard (%d байт)", n)
	}
	if r.currentPeer() != peerBefore {
		t.Fatalf("повтор старого пакета переключил собеседника на %v", r.currentPeer())
	}
	if r.dropped.Load() != 1 || r.fwdPackets.Load() != fwdBefore {
		t.Fatalf("повтор должен быть посчитан один раз и только как выброшенный: dropped=%d, переслано %d → %d",
			r.dropped.Load(), fwdBefore, r.fwdPackets.Load())
	}
}

// Опоздавший пакет настоящего клиента (метка старее последней, но адрес —
// текущий) выбрасывать нельзя: пакеты в сети могут обгонять друг друга.
// Он пересылается в WireGuard, а запомненная метка назад не откатывается.
func TestLatePacketFromCurrentPeer(t *testing.T) {
	obfs := mustObfuscator(t, testKey, 0, 63)
	wgServer := udpListen(t)
	r, serverAddr := startRelay(t, false, wgServer.LocalAddr(), obfs)

	client := udpDial(t, serverAddr)
	older, _ := obfs.Wrap(fakeWG(128, 4))
	newer, _ := obfs.Wrap(fakeWG(128, 4))
	client.Write(newer) // «обогнавший» пакет пришёл первым
	readWithTimeout(t, wgServer)
	r.mu.Lock()
	tsBefore := r.peerTS
	r.mu.Unlock()

	client.Write(older) // опоздавший — с того же адреса
	readWithTimeout(t, wgServer)
	r.mu.Lock()
	tsAfter := r.peerTS
	r.mu.Unlock()
	if r.dropped.Load() != 0 || tsAfter != tsBefore {
		t.Fatalf("опоздавший пакет своего клиента: dropped=%d (ожидали 0), метка %d → %d (не должна меняться)",
			r.dropped.Load(), tsBefore, tsAfter)
	}
}

// Клиент сменил адрес (ноутбук перешёл в другую сеть): его пакеты приходят на
// сервер-прокси с нового адреса и со свежей меткой. Сервер должен принять
// первый же такой пакет, переслать его в WireGuard и отправлять ответы на
// новый адрес. Опоздавший пакет со старого адреса при этом выбрасывается, а
// если клиент вернулся на старый адрес — адрес переключается обратно (Р-8).
func TestClientRoaming(t *testing.T) {
	obfs := mustObfuscator(t, testKey, 0, 63)
	wgServer := udpListen(t)
	r, serverAddr := startRelay(t, false, wgServer.LocalAddr(), obfs)

	oldAddr := udpDial(t, serverAddr) // клиент-прокси до переезда
	newAddr := udpDial(t, serverAddr) // он же после переезда: другой адрес (порт)

	// Пакеты упаковываем заранее и по порядку, чтобы метки шли по возрастанию:
	// first < late < moved < back.
	first, _ := obfs.Wrap(fakeWG(148, 1))
	late, _ := obfs.Wrap(fakeWG(128, 4))
	moved, _ := obfs.Wrap(fakeWG(128, 4))
	back, _ := obfs.Wrap(fakeWG(128, 4))

	oldAddr.Write(first)
	_, wgFrom := readWithTimeout(t, wgServer)

	// Переезд: первый же пакет с нового адреса принят и переслан.
	newAddr.Write(moved)
	readWithTimeout(t, wgServer)
	if got, want := r.currentPeer(), newAddr.LocalAddr().(*net.UDPAddr).AddrPort(); got != want {
		t.Fatalf("после переезда собеседник %v, ожидали новый адрес %v", got, want)
	}
	// Ответ WireGuard уходит на новый адрес.
	wgServer.WriteTo(fakeWG(92, 2), wgFrom)
	readWithTimeout(t, newAddr)

	// Пакет, отправленный ещё со старого адреса и опоздавший: метка старее —
	// выбрасывается, адрес не меняется.
	oldAddr.Write(late)
	wgServer.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, _, err := wgServer.ReadFrom(make([]byte, 2000)); err == nil {
		t.Fatalf("опоздавший пакет со старого адреса дошёл до WireGuard (%d байт)", n)
	}
	if r.dropped.Load() != 1 {
		t.Fatalf("ожидали 1 выброшенный пакет, получили %d", r.dropped.Load())
	}

	// Клиент вернулся на старый адрес: свежая метка — адрес переключается обратно.
	oldAddr.Write(back)
	readWithTimeout(t, wgServer)
	if got, want := r.currentPeer(), oldAddr.LocalAddr().(*net.UDPAddr).AddrPort(); got != want {
		t.Fatalf("после возвращения собеседник %v, ожидали старый адрес %v", got, want)
	}
}

// В сокет upstream принимаются пакеты только от адреса upstream. Сокет
// неподключённый (Р-20), ядро чужих не отсеивает, поэтому это делает реле.
// Иначе посторонний мог бы прислать серверу-прокси открытый пакет, и тот
// упаковал бы его нашим ключом и отправил клиенту.
func TestUpstreamAcceptsOnlyUpstreamAddr(t *testing.T) {
	obfs := mustObfuscator(t, testKey, 0, 63)
	wgServer := udpListen(t)
	r, serverAddr := startRelay(t, false, wgServer.LocalAddr(), obfs)

	client := udpDial(t, serverAddr)
	good, _ := obfs.Wrap(fakeWG(148, 1))
	client.Write(good)
	_, wgFrom := readWithTimeout(t, wgServer) // wgFrom — адрес сокета upstream реле

	stranger := udpDial(t, wgFrom) // посторонний пишет прямо в сокет upstream
	stranger.Write(fakeWG(92, 2))
	client.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, err := client.Read(make([]byte, 2000)); err == nil {
		t.Fatalf("пакет постороннего упакован и отправлен клиенту (%d байт)", n)
	}
	if r.dropped.Load() != 1 {
		t.Fatalf("ожидали 1 выброшенный пакет, получили %d", r.dropped.Load())
	}

	// Настоящий WireGuard отвечает с адреса upstream — ответ доходит до клиента.
	client.SetReadDeadline(time.Time{})
	wgServer.WriteTo(fakeWG(92, 2), wgFrom)
	readWithTimeout(t, client)
}
