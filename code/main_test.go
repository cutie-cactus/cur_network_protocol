// main_test.go — проверки расчётов из main.go: подсказка по MTU и
// предупреждение о диапазоне добивки. Сам запуск (флаги, сокеты, сигналы)
// проверяется стендом: scripts/up-obfuscated.sh.
package main

import "testing"

// Предел MTU туннеля из Р-10: при добивке 0..63 обёртка добавляет до 112 байт,
// и в сеть с MTU 1500 помещается туннель с MTU 1328 (IPv4) или 1308 (IPv6).
func TestMaxTunnelMTU(t *testing.T) {
	o := mustObfuscator(t, testKey, 0, 63)
	if o.Overhead() != 112 {
		t.Fatalf("накладные расходы при добивке 0..63: получили %d, ожидали 112", o.Overhead())
	}
	if got := maxTunnelMTU(ethernetMTU, ipv4HeaderLen, o.Overhead()); got != 1328 {
		t.Errorf("IPv4: получили %d, ожидали 1328", got)
	}
	if got := maxTunnelMTU(ethernetMTU, ipv6HeaderLen, o.Overhead()); got != 1308 {
		t.Errorf("IPv6: получили %d, ожидали 1308", got)
	}
	// Самый большой пакет: WireGuard дополняет данные до кратного 16, но не
	// больше MTU. 1328 кратно 16, значит пакет WireGuard — 1328 + 32 = 1360, а
	// на проводе с самой длинной добивкой — ровно 1500 байт вместе с IP и UDP.
	wire := FixedOverhead + 63 + 1328 + wgOverhead
	if total := ipv4HeaderLen + udpHeaderLen + wire; total != ethernetMTU {
		t.Errorf("самый большой пакет IPv4: %d байт, ожидали ровно %d", total, ethernetMTU)
	}
}

// Остаток длины по модулю 16 равномерен только при числе вариантов добивки,
// кратном 16 (Р-7). Заодно тест считает это напрямую: перебирает все длины
// добивки и смотрит, сколько раз встретился каждый остаток.
func TestPadSpanIsUniform(t *testing.T) {
	cases := []struct {
		jmin, jmax int
		want       bool
	}{
		{0, 63, true},   // 64 варианта — значение по умолчанию
		{0, 64, false},  // 65 вариантов — диапазон прошлой редакции
		{0, 15, true},   // 16 вариантов
		{0, 0, false},   // без добивки: остаток вообще постоянный
		{8, 63, false},  // 56 вариантов
		{16, 79, true},  // 64 варианта, сдвинутый диапазон
		{0, 255, true},  // 256 вариантов — максимум
		{1, 255, false}, // 255 вариантов
	}
	for _, c := range cases {
		if got := padSpanIsUniform(c.jmin, c.jmax); got != c.want {
			t.Errorf("добивка %d..%d: получили %v, ожидали %v", c.jmin, c.jmax, got, c.want)
		}
		// Прямая проверка: длина на проводе = 49 + L + P, где L кратно 16.
		var count [16]int
		for p := c.jmin; p <= c.jmax; p++ {
			count[(FixedOverhead+32+p)%16]++
		}
		uniform := true
		for _, n := range count {
			if n != count[0] {
				uniform = false
			}
		}
		if uniform != c.want {
			t.Errorf("добивка %d..%d: прямой подсчёт остатков даёт равномерность %v, ожидали %v (%v)",
				c.jmin, c.jmax, uniform, c.want, count)
		}
	}
}
