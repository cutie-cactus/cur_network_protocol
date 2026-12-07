// obfs-proxy — UDP-реле, которое прячет трафик WireGuard от сигнатурного DPI.
//
// Один бинарник, два режима:
//
//	client: слушает локальный порт, на который смотрит endpoint WireGuard,
//	        упаковывает пакеты и шлёт их серверу-прокси;
//	server: принимает упакованные пакеты, распаковывает и отдаёт настоящему
//	        WireGuard-серверу; его ответы упаковывает и шлёт обратно.
//
// Пример (клиент и сервер на разных машинах). Ключ — 32 случайных байта в
// base64, а не пароль; на обеих машинах он должен быть одинаковым. Передаём
// его через переменную окружения OBFS_PSK, а не флагом -psk: аргументы
// командной строки видны всем пользователям в `ps` (Р-9).
//
//	wg genpsk > obfs.psk        # один раз; файл перенести на вторую машину
//
//	OBFS_PSK=$(cat obfs.psk) obfs-proxy -mode server -listen 10.0.0.2:40000 -upstream 127.0.0.1:51820
//	OBFS_PSK=$(cat obfs.psk) obfs-proxy -mode client -listen 127.0.0.1:7000 -upstream 10.0.0.2:40000
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	// ---- 1. Параметры командной строки ----
	mode := flag.String("mode", "", "режим работы: client или server")
	listen := flag.String("listen", "", "адрес:порт, на котором слушать (client: куда шлёт WireGuard; server: куда шлёт клиент-прокси)")
	upstream := flag.String("upstream", "", "адрес:порт, куда пересылать (client: сервер-прокси; server: настоящий WireGuard)")
	// -bind нужен стенду ради предсказуемого порта в дампе (Р-11). Если указать
	// здесь конкретный IP, сокет привяжется к нему и не переживёт смену адреса
	// машины; поэтому стенд задаёт только порт: «-bind :40001» (Р-20).
	bind := flag.String("bind", "", "необязательно: локальный [адрес]:порт для сокета upstream, например :40001 (по умолчанию ядро выберет адрес и порт само)")
	psk := flag.String("psk", "", "общий ключ обёртки: 32 байта в base64 (сгенерировать: wg genpsk); если не задан — из переменной OBFS_PSK")
	jmin := flag.Int("jmin", 0, "минимальная длина добивки (junk), байт")
	// По умолчанию 0..63: ровно 64 варианта длины добивки. Число вариантов кратно
	// 16 не случайно — так остаток длины пакета от деления на 16 равномерен (Р-7).
	jmax := flag.Int("jmax", 63, "максимальная длина добивки (junk), байт (не больше 255)")
	verbose := flag.Bool("v", false, "печатать строку лога на каждый пакет")
	flag.Parse()

	// Префикс [client]/[server] и время с микросекундами — чтобы строки лога
	// легко сопоставлялись с пакетами в Wireshark.
	logger := log.New(os.Stderr, fmt.Sprintf("[%s] ", *mode), log.Ltime|log.Lmicroseconds)

	// Аргументы командной строки любой пользователь видит через `ps`, поэтому
	// ключ лучше передавать через переменную окружения (Р-9). Флаг -psk оставлен,
	// потому что ТЗ требует задавать параметры флагами, но о цене предупреждаем.
	if *psk == "" {
		*psk = os.Getenv("OBFS_PSK")
	} else {
		logger.Printf("внимание: ключ задан флагом -psk и виден всем пользователям в выводе ps; безопаснее переменная окружения OBFS_PSK")
	}

	// ---- 2. Проверка параметров ----
	// listenIsPlain: на какой стороне чистый WireGuard (см. relay.go).
	var listenIsPlain bool
	switch *mode {
	case "client":
		listenIsPlain = true
	case "server":
		listenIsPlain = false
	default:
		fatalUsage("нужно указать -mode client или -mode server")
	}
	if *listen == "" || *upstream == "" {
		fatalUsage("нужно указать -listen и -upstream")
	}

	key, err := ParsePSK(*psk)
	if err != nil {
		fatalUsage(err.Error())
	}
	obfs, err := NewObfuscator(key, *jmin, *jmax)
	if err != nil {
		fatalUsage(err.Error())
	}

	// ---- 3. Открываем сокеты ----
	// ResolveUDPAddr превращает строку "ip:порт" в адрес.
	listenAddr, err := net.ResolveUDPAddr("udp", *listen)
	if err != nil {
		logger.Fatalf("неверный -listen: %v", err)
	}
	upstreamAddr, err := net.ResolveUDPAddr("udp", *upstream)
	if err != nil {
		logger.Fatalf("неверный -upstream: %v", err)
	}
	// Локальный адрес сокета upstream. По умолчанию — «любой адрес, любой порт»:
	// пустая структура UDPAddr означает 0.0.0.0:0 (или [::]:0 для IPv6).
	bindAddr := &net.UDPAddr{}
	if *bind != "" {
		if bindAddr, err = net.ResolveUDPAddr("udp", *bind); err != nil {
			logger.Fatalf("неверный -bind: %v", err)
		}
	}
	// Семейство адресов сокета upstream берём от адреса назначения: udp4 для
	// IPv4, udp6 для IPv6. Так адреса входящих пакетов приходят в том же виде,
	// что и upstreamAddr, и их можно сравнивать напрямую.
	upstreamNet := "udp6"
	if upstreamAddr.IP.To4() != nil {
		upstreamNet = "udp4"
	}

	// Слушающий сокет: принимает датаграммы от любого отправителя.
	listenConn, err := net.ListenUDP("udp", listenAddr)
	if err != nil {
		logger.Fatalf("не удалось слушать %s: %v", listenAddr, err)
	}
	// Сокет upstream — тоже обычный неподключённый (ListenUDP, а не DialUDP).
	// «Подключённый» сокет (connect) запоминает не только адрес назначения, но
	// и свой локальный IP — тот, что был у машины в момент запуска. Когда у
	// клиента меняется IP (ноутбук перешёл с Wi-Fi на LTE, сменилась вышка),
	// такой сокет продолжает слать со старого адреса, и связь пропадает до
	// перезапуска. Неподключённый сокет выбирает адрес отправителя при каждой
	// отправке — так же работает сам WireGuard (Р-20).
	upstreamConn, err := net.ListenUDP(upstreamNet, bindAddr)
	if err != nil {
		logger.Fatalf("не удалось открыть сокет для связи с %s: %v", upstreamAddr, err)
	}

	relay := NewRelay(listenConn, upstreamConn, upstreamAddr.AddrPort(), listenIsPlain, obfs, logger, *verbose)

	logger.Printf("старт: listen %s, upstream %s (локальный адрес %s), добивка %d..%d байт",
		listenConn.LocalAddr(), upstreamAddr, upstreamConn.LocalAddr(), *jmin, *jmax)
	// Подсказка по MTU (Р-10, вывод формулы — в SPEC.md). Считаем для сети с
	// MTU 1500 и для обоих вариантов транспорта между прокси: IPv4 и IPv6.
	logger.Printf("обёртка добавляет до %d байт; при MTU сети %d MTU интерфейса WireGuard должен быть не больше %d (транспорт IPv4) или %d (транспорт IPv6)",
		obfs.Overhead(), ethernetMTU,
		maxTunnelMTU(ethernetMTU, ipv4HeaderLen, obfs.Overhead()),
		maxTunnelMTU(ethernetMTU, ipv6HeaderLen, obfs.Overhead()))
	// Предупреждение про диапазон добивки (Р-7).
	if !padSpanIsUniform(*jmin, *jmax) {
		logger.Printf("внимание: число вариантов длины добивки (%d) не кратно 16 — распределение длин пакетов по модулю 16 будет неравномерным (см. DECISIONS.md, Р-7)", *jmax-*jmin+1)
	}

	// ---- 4. Корректное завершение по Ctrl+C / kill ----
	// NotifyContext отменяет ctx при получении SIGINT или SIGTERM.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()  // ждём сигнала
		relay.Close() // закрытие сокетов разблокирует и завершит оба цикла
	}()

	relay.Run() // работает, пока не закроют сокеты
	logger.Printf("остановлен. %s", relay.Stats())
}

// Размеры заголовков для расчёта MTU (Р-10).
const (
	ethernetMTU   = 1500 // MTU обычной сети Ethernet
	ipv4HeaderLen = 20   // заголовок IPv4 без опций
	ipv6HeaderLen = 40   // заголовок IPv6
	udpHeaderLen  = 8    // заголовок UDP
	wgOverhead    = 32   // WireGuard: 16 байт заголовка данных + 16 байт тега
)

// maxTunnelMTU — наибольший MTU интерфейса WireGuard, при котором самый большой
// пакет вместе с обёрткой ещё помещается в сеть с MTU linkMTU без фрагментации:
//
//	заголовок IP + заголовок UDP + обёртка (overhead) + WireGuard (32) + MTU туннеля <= linkMTU
//
// ipHeader — 20 для IPv4 или 40 для IPv6, overhead — Obfuscator.Overhead().
func maxTunnelMTU(linkMTU, ipHeader, overhead int) int {
	return linkMTU - ipHeader - udpHeaderLen - overhead - wgOverhead
}

// padSpanIsUniform — даёт ли диапазон добивки [jmin, jmax] равномерный остаток
// длины пакета от деления на 16 (Р-7). Пакеты данных WireGuard всегда кратны
// 16 байтам, а постоянная часть обёртки — 49 байт, поэтому остаток «длина на
// проводе mod 16» зависит только от длины добивки. Он равномерен, когда число
// вариантов добивки кратно 16: тогда на каждый остаток приходится поровну
// значений. Иначе какие-то остатки встречаются чаще — это статистический след.
func padSpanIsUniform(jmin, jmax int) bool {
	return (jmax-jmin+1)%16 == 0
}

// fatalUsage печатает ошибку и подсказку по флагам и завершает программу.
func fatalUsage(msg string) {
	fmt.Fprintf(os.Stderr, "ошибка: %s\n\n", msg)
	flag.Usage()
	os.Exit(2)
}
