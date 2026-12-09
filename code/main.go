// obfs-proxy — UDP-реле, которое прячет трафик WireGuard от тех, кто ищет
// WireGuard, и переносит его в открыто задекларированном протоколе obfs
// (SPEC.md).
//
// Один бинарник, два режима — какой, задаётся в конфиге (mode):
//
//	client: слушает локальный порт, на который смотрит endpoint WireGuard,
//	        упаковывает пакеты правилом своей сессии и шлёт серверу-прокси;
//	server: принимает пакеты многих абонентов, распаковывает и отдаёт
//	        настоящему WireGuard; его ответы упаковывает и шлёт обратно.
//
// Все параметры — в конфиге (Р-28), ключи — в конфигурации WireGuard (Р-26):
//
//	obfs-proxy -config client.conf          # строка лога на важные события
//	obfs-proxy -config server.conf -v       # плюс строка на каждый пакет
//
// Сигнал SIGUSR1 клиенту — сменить правило сейчас, не дожидаясь интервала:
//
//	kill -USR1 <pid клиента-прокси>
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	configPath := flag.String("config", "", "файл конфигурации obfs-proxy (обязательно)")
	verbose := flag.Bool("v", false, "печатать строку лога на каждый пакет")
	flag.Parse()
	if *configPath == "" {
		fatalUsage("нужно указать -config")
	}

	cfg, err := LoadProxyConfig(*configPath)
	if err != nil {
		fatalUsage(err.Error())
	}
	// Префикс [client]/[server] и время с микросекундами — чтобы строки лога
	// легко сопоставлялись с пакетами в Wireshark.
	l := &logger{
		Logger:  log.New(os.Stderr, fmt.Sprintf("[%s] ", cfg.Mode), log.Ltime|log.Lmicroseconds),
		verbose: *verbose,
	}

	// Корректное завершение по Ctrl+C / kill: закрытие сокетов разблокирует
	// и завершит все циклы чтения.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Журнал ключей для Wireshark — только если задан в конфиге (Р-34).
	kl, err := openKeyLog(cfg.KeyLog)
	if err != nil {
		l.Fatalf("журнал ключей: %v", err)
	}
	if kl != nil {
		l.Printf("внимание: пишу ключи сессий в %s — это нужно только для разбора в Wireshark", cfg.KeyLog)
	}

	if cfg.Mode == "client" {
		runClient(ctx, cfg, kl, l)
	} else {
		runServer(ctx, cfg, kl, l)
	}
	l.Printf("остановлен. %s", l.stats())
}

func runClient(ctx context.Context, cfg *ProxyConfig, kl *keyLog, l *logger) {
	listen, err := netip.ParseAddrPort(cfg.Listen)
	if err != nil {
		l.Fatalf("неверный listen: %v", err)
	}
	server, err := resolve(cfg.Server)
	if err != nil {
		l.Fatalf("неверный server: %v", err)
	}
	// Ключ абонента — PresharedKey того пира WireGuard, чей Endpoint указывает
	// на нас (SPEC, раздел 3).
	wgConf, err := LoadWGConfig(cfg.WireGuardConfig)
	if err != nil {
		l.Fatalf("конфигурация WireGuard: %v", err)
	}
	peer, err := wgConf.ClientPeer(listen)
	if err != nil {
		l.Fatalf("%s: %v", cfg.WireGuardConfig, err)
	}

	wgConn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(listen))
	if err != nil {
		l.Fatalf("не удалось слушать %s: %v", listen, err)
	}
	// Сокет к серверу — неподключённый (ListenUDP, а не DialUDP). Подключённый
	// запоминает свой локальный IP на момент запуска, и после смены сети
	// (Wi-Fi → LTE) продолжал бы слать со старого адреса. Неподключённый
	// выбирает адрес отправителя при каждой отправке — так же делает сам
	// WireGuard (Р-20). bind задаёт только порт — ради предсказуемого дампа (Р-11).
	bind := &net.UDPAddr{}
	if cfg.Bind != "" {
		if bind, err = net.ResolveUDPAddr("udp", cfg.Bind); err != nil {
			l.Fatalf("неверный bind: %v", err)
		}
	}
	network := "udp4"
	if server.Addr().Is6() {
		network = "udp6"
	}
	srvConn, err := net.ListenUDP(network, bind)
	if err != nil {
		l.Fatalf("не удалось открыть сокет для связи с сервером: %v", err)
	}

	c := NewClient(wgConn, srvConn, server, DeriveKeys(peer.PresharedKey), cfg.Rule0, cfg.ChangeInterval, kl, l)
	l.Printf("старт: WireGuard → %s, сервер %s (локальный адрес %s); ключ обёртки — PresharedKey пира %s; правило 0 = %v; смена правила каждые %v",
		wgConn.LocalAddr(), server, srvConn.LocalAddr(), shortKey(peer.PublicKey), cfg.Rule0, cfg.ChangeInterval)
	logMTU(l, server.Addr().Is6())

	// SIGUSR1 — сменить правило сейчас (для показа).
	usr1 := make(chan os.Signal, 1)
	signal.Notify(usr1, syscall.SIGUSR1)
	go func() {
		for {
			select {
			case <-usr1:
				l.Printf("SIGUSR1: меняю правило сейчас")
				c.ChangeNow()
			case <-ctx.Done():
				c.Close()
				return
			}
		}
	}()
	c.Run()
}

func runServer(ctx context.Context, cfg *ProxyConfig, kl *keyLog, l *logger) {
	listenAddr, err := resolve(cfg.Listen)
	if err != nil {
		l.Fatalf("неверный listen: %v", err)
	}
	// Адрес WireGuard: из конфига или 127.0.0.1:ListenPort из конфигурации
	// WireGuard — чтобы не задавать один порт в двух местах.
	wgAddrStr := cfg.WireGuard
	if wgAddrStr == "" {
		wgConf, err := LoadWGConfig(cfg.WireGuardConfig)
		if err != nil {
			l.Fatalf("конфигурация WireGuard: %v", err)
		}
		if wgConf.ListenPort == 0 {
			l.Fatalf("%s: нет ListenPort — задай адрес WireGuard параметром wireguard", cfg.WireGuardConfig)
		}
		wgAddrStr = fmt.Sprintf("127.0.0.1:%d", wgConf.ListenPort)
	}
	wgAddr, err := resolve(wgAddrStr)
	if err != nil {
		l.Fatalf("неверный адрес WireGuard: %v", err)
	}

	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(listenAddr))
	if err != nil {
		l.Fatalf("не удалось слушать %s: %v", listenAddr, err)
	}
	s, err := NewServer(conn, wgAddr, cfg.WireGuardConfig, cfg.Rule0, cfg.Allow, cfg.SessionTimeout, kl, l)
	if err != nil {
		l.Fatalf("конфигурация WireGuard: %v", err)
	}
	l.Printf("старт: слушаю %s, WireGuard %s; правило 0 = %v; разрешено: %v; сессия забывается через %v молчания",
		conn.LocalAddr(), wgAddr, cfg.Rule0, cfg.Allow, cfg.SessionTimeout)
	logMTU(l, listenAddr.Addr().Is6())

	go func() {
		<-ctx.Done()
		s.Close()
	}()
	s.Run()
}

// resolve — «адрес:порт» в адрес; имя хоста тоже допускается.
func resolve(s string) (netip.AddrPort, error) {
	a, err := net.ResolveUDPAddr("udp", s)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return unmap(a.AddrPort()), nil
}

// Размеры заголовков для расчёта MTU (Р-10, SPEC, раздел 9).
const (
	ethernetMTU   = 1500 // MTU обычной сети Ethernet
	ipv4HeaderLen = 20   // заголовок IPv4 без опций
	ipv6HeaderLen = 40   // заголовок IPv6
	udpHeaderLen  = 8    // заголовок UDP
	wgOverhead    = 32   // WireGuard: 16 байт заголовка данных + 16 байт тега
)

// maxTunnelMTU — наибольший MTU интерфейса WireGuard, при котором самый большой
// пакет вместе с обёрткой помещается в сеть с MTU linkMTU без фрагментации:
//
//	заголовок IP + заголовок UDP + обёртка (до 113) + WireGuard (32) + MTU туннеля <= linkMTU
func maxTunnelMTU(linkMTU, ipHeader int) int {
	return linkMTU - ipHeader - udpHeaderLen - MaxOverhead - wgOverhead
}

func logMTU(l *logger, ipv6 bool) {
	ip, name := ipv4HeaderLen, "IPv4"
	if ipv6 {
		ip, name = ipv6HeaderLen, "IPv6"
	}
	l.Printf("обёртка добавляет до %d байт; при MTU сети %d MTU интерфейса WireGuard должен быть не больше %d (транспорт %s)",
		MaxOverhead, ethernetMTU, maxTunnelMTU(ethernetMTU, ip), name)
}

// fatalUsage печатает ошибку и подсказку по флагам и завершает программу.
func fatalUsage(msg string) {
	fmt.Fprintf(os.Stderr, "ошибка: %s\n\n", msg)
	flag.Usage()
	os.Exit(2)
}
