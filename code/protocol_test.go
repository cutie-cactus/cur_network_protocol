// protocol_test.go — тесты формата пакета, ключей и правил (SPEC, разделы 3–6, 10).
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// testPSK — ключ из контрольного примера: 00 01 02 … 1f.
func testPSK() []byte {
	k := make([]byte, KeySize)
	for i := range k {
		k[i] = byte(i)
	}
	return k
}

// wgPacket — пакет «как от WireGuard»: тип t, три нуля, дальше байты-заполнитель.
func wgPacket(t uint8, size int) []byte {
	p := make([]byte, size)
	p[0] = t
	for i := 4; i < size; i++ {
		p[i] = byte(i*7 + 3)
	}
	return p
}

// Размеры настоящих сообщений WireGuard (SPEC, раздел 9).
var wgSizes = []struct {
	t    uint8
	size int
}{{1, 148}, {2, 92}, {3, 64}, {4, 32}, {4, 128}, {4, 1382}}

func TestHeaderRoundTrip(t *testing.T) {
	keys := DeriveKeys(testPSK())
	for typ := TypeData; typ <= TypeReset; typ++ {
		h := Header{Type: typ, Rule: 7, Session: 0xDEADBEEF, Seq: 0x01020304}
		pkt := SealControl(keys.ClientToServer, h, []byte{1, 2, 3})
		got, err := ParseHeader(pkt)
		if err != nil {
			t.Fatalf("%v: %v", typ, err)
		}
		h.JunkLen = got.JunkLen // её выбрал SealControl
		if got != h {
			t.Fatalf("заголовок %+v, а записывали %+v", got, h)
		}
		if got.JunkLen > MaxJunk {
			t.Fatalf("мусора %d > %d", got.JunkLen, MaxJunk)
		}
		if !bytes.Equal(Body(pkt, got), []byte{1, 2, 3}) {
			t.Fatalf("тело %x", Body(pkt, got))
		}
		// Первый байт — 0x30…0x34: никогда не 1–4, эвристика WireGuard не сработает.
		if pkt[0] < 0x30 || pkt[0] > 0x34 {
			t.Fatalf("первый байт %#x", pkt[0])
		}
	}
}

func TestParseHeaderRejects(t *testing.T) {
	keys := DeriveKeys(testPSK())
	good := SealControl(keys.ClientToServer, Header{Type: TypeChange, Rule: 1}, []byte{1, 1, 0})
	cases := map[string][]byte{
		"короткий":        good[:FixedOverhead-1],
		"версия 2":        append([]byte{0x20}, good[1:]...),
		"тип 5":           append([]byte{0x35}, good[1:]...),
		"заголовок WG":    append([]byte{0x01, 0, 0, 0}, good[4:]...),
		"мусор не влезет": append(append([]byte{}, good[:10]...), append([]byte{255}, good[11:]...)...),
	}
	for name, pkt := range cases {
		if _, err := ParseHeader(pkt); err == nil {
			t.Errorf("%s: пакет принят", name)
		}
	}
}

// Любой изменённый байт — тег не сходится.
func TestTagDetectsTampering(t *testing.T) {
	keys := DeriveKeys(testPSK())
	pkt, err := SealData(keys.ClientToServer, Header{Rule: 1, Session: 5, Seq: 9}, Rule{HeaderRange, JunkRandom, true}, wgPacket(1, 148))
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(keys.ClientToServer, pkt) {
		t.Fatal("свой пакет не прошёл проверку")
	}
	for i := range pkt {
		bad := bytes.Clone(pkt)
		bad[i] ^= 0x01
		if Verify(keys.ClientToServer, bad) {
			t.Fatalf("изменён байт %d — тег всё равно сошёлся", i)
		}
	}
}

// Ключи направлений разные: пакет клиента, отражённый обратно клиенту,
// не проходит проверку ключом сервера. Чужой PSK — тоже не проходит.
func TestKeysDirectionsAndOtherPSK(t *testing.T) {
	keys := DeriveKeys(testPSK())
	if bytes.Equal(keys.ClientToServer.raw, keys.ServerToClient.raw) {
		t.Fatal("ключи направлений совпали")
	}
	pkt := SealControl(keys.ClientToServer, Header{Type: TypeChange, Rule: 1}, []byte{1, 1, 0})
	if Verify(keys.ServerToClient, pkt) {
		t.Fatal("пакет клиента прошёл проверку ключом сервера")
	}
	other := DeriveKeys(bytes.Repeat([]byte{0x55}, KeySize))
	if Verify(other.ClientToServer, pkt) {
		t.Fatal("пакет прошёл проверку чужим ключом")
	}
}

// Все 18 правил на всех видах сообщений WireGuard: распаковка возвращает
// исходный пакет байт в байт, мусор — по своей стратегии.
func TestAllRulesRoundTrip(t *testing.T) {
	keys := DeriveKeys(testPSK())
	rules := AllRules()
	if len(rules) != 18 {
		t.Fatalf("правил %d, ожидалось 18", len(rules))
	}
	for _, rule := range rules {
		for _, w := range wgSizes {
			for _, seq := range []uint32{1, 2, 3, 1 << 24, 0xFFFFFFFF} {
				wg := wgPacket(w.t, w.size)
				pkt, err := SealData(keys.ServerToClient, Header{Rule: 3, Session: 42, Seq: seq}, rule, wg)
				if err != nil {
					t.Fatalf("%v: %v", rule, err)
				}
				h, err := ParseHeader(pkt)
				if err != nil || !Verify(keys.ServerToClient, pkt) {
					t.Fatalf("%v: пакет не разобран: %v", rule, err)
				}
				// Мусор по стратегии (SPEC, 6.2).
				j := int(h.JunkLen)
				switch {
				case j > MaxJunk:
					t.Fatalf("%v: мусора %d", rule, j)
				case rule.Junk == JunkFixed && j != fixedJunk[w.t]:
					t.Fatalf("%v: М1 для типа %d дал %d", rule, w.t, j)
				case rule.Junk == JunkAlign && len(pkt)%64 != 0:
					t.Fatalf("%v: М3 дал длину %d, не кратную 64", rule, len(pkt))
				}
				// Подменённое начало тела не равно исходному заголовку WireGuard.
				body := Body(pkt, h)
				start := body[:4]
				if rule.Reverse {
					start = []byte{body[len(body)-1], body[len(body)-2], body[len(body)-3], body[len(body)-4]}
				}
				if bytes.Equal(start, wg[:4]) {
					t.Fatalf("%v, №%d: первые 4 байта не подменены: %x", rule, seq, start)
				}
				got, err := rule.Unpack(body, h.Seq)
				if err != nil || !bytes.Equal(got, wg) {
					t.Fatalf("%v, тип %d, %d байт, №%d: распаковано %v (ошибка %v)", rule, w.t, w.size, seq, len(got), err)
				}
			}
		}
	}
}

// Быстрый реверс (по 8 байт) даёт то же, что переворот по одному байту, на
// любых длинах — и чётных, и нечётных, и меньше 16.
func TestReverse(t *testing.T) {
	for n := 0; n <= 100; n++ {
		b := wgPacket(1, max(n, 4))[:n]
		want := make([]byte, n)
		for i := range b {
			want[n-1-i] = b[i]
		}
		reverse(b)
		if !bytes.Equal(b, want) {
			t.Fatalf("длина %d: %x, ожидалось %x", n, b, want)
		}
	}
}

// Значения З2 попадают в диапазон своего типа.
func TestRangeStrategyRanges(t *testing.T) {
	r := Rule{HeaderRange, JunkFixed, false}
	for typ := uint8(1); typ <= 4; typ++ {
		for range 1000 {
			v := r.replaceHeader(typ, 1)
			if v < rangeLow[typ] || v > rangeHigh[typ] {
				t.Fatalf("тип %d: %08x вне диапазона", typ, v)
			}
			if got, err := r.restoreType(v, 1); err != nil || got != typ {
				t.Fatalf("тип %d: восстановлен %d (%v)", typ, got, err)
			}
		}
	}
}

// Неверные первые 4 байта не восстанавливаются — такой пакет выбрасывается.
func TestRestoreRejects(t *testing.T) {
	cases := []struct {
		rule Rule
		v    uint32
	}{
		{Rule{HeaderConst, JunkFixed, false}, 0x12345678},       // нет в таблице
		{Rule{HeaderRange, JunkFixed, false}, 0x0FFFFFFF},       // диапазона 0x0… нет
		{Rule{HeaderMask, JunkFixed, false}, 0x04000000 ^ 0x01}, // после маски не «T 00 00 00»
	}
	for _, c := range cases {
		if _, err := c.rule.restoreType(c.v, 0); err == nil {
			t.Errorf("%v: значение %08x принято", c.rule, c.v)
		}
	}
	// Не пакет WireGuard отправитель не упаковывает.
	if _, err := SealData(DeriveKeys(testPSK()).ClientToServer, Header{}, Rule{HeaderConst, JunkFixed, false}, []byte{4, 0, 0, 1, 9, 9}); err == nil {
		t.Error("упакован пакет с ненулевым байтом 3")
	}
}

func TestParseRuleAndAllow(t *testing.T) {
	r, err := ParseRule("range align reverse")
	if err != nil || r != (Rule{HeaderRange, JunkAlign, true}) {
		t.Fatalf("%v %v", r, err)
	}
	for _, bad := range []string{"", "range", "range xxx", "zzz align", "range align back", "a b c d"} {
		if _, err := ParseRule(bad); err == nil {
			t.Errorf("%q принято", bad)
		}
	}
	a, err := parseAllow("const fixed random")
	if err != nil {
		t.Fatal(err)
	}
	if !a.Allows(Rule{HeaderConst, JunkRandom, false}) || a.Allows(Rule{HeaderConst, JunkRandom, true}) || a.Allows(Rule{HeaderMask, JunkFixed, false}) {
		t.Fatal("allow работает неверно")
	}
	if _, err := parseAllow("reverse"); err == nil {
		t.Error("allow без стратегий принят")
	}
	if b, err := DecodeRule([]byte{2, 3, 1}); err != nil || b != (Rule{HeaderRange, JunkAlign, true}) {
		t.Fatalf("DecodeRule: %v %v", b, err)
	}
	for _, bad := range [][]byte{{0, 1, 0}, {1, 4, 0}, {1, 1, 2}, {1, 1}} {
		if _, err := DecodeRule(bad); err == nil {
			t.Errorf("DecodeRule(%v) принято", bad)
		}
	}
}

// Контрольный пример из SPEC.md, раздел 10. Те же байты получает независимая
// реализация scripts/spec-vector.py.
const (
	specVectorKcs  = "6e1c899f0a878f22410ad572b583cd68879caa8612e4373348c7a8866f7c8346"
	specVectorWire = "300101020304000000010cabaaa9a8a7a6a5a4a3a2a1a0b179379aeeeeeeeeeeeeeeeeeeeeeeee6c09accc3464bbd584affe2204597cf2"
)

func TestSpecVector(t *testing.T) {
	saved := junkFill
	junkFill = func(b []byte) { // в примере мусор известный: ee × 12
		for i := range b {
			b[i] = 0xee
		}
	}
	defer func() { junkFill = saved }()

	psk, _ := base64.StdEncoding.DecodeString("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
	keys := DeriveKeys(psk)
	wg, _ := hex.DecodeString("04000000a0a1a2a3a4a5a6a7a8a9aaab")
	rule := Rule{HeaderMask, JunkFixed, true}
	pkt, err := SealData(keys.ClientToServer, Header{Rule: 1, Session: 0x01020304, Seq: 1}, rule, wg)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("K_cs = %x", keys.ClientToServer.raw)
	t.Logf("пакет = %x", pkt)
	if hex.EncodeToString(keys.ClientToServer.raw) != specVectorKcs || hex.EncodeToString(pkt) != specVectorWire {
		t.Fatal("контрольный пример не совпал со SPEC.md")
	}
	// И обратно: разбор возвращает исходный пакет WireGuard.
	h, _ := ParseHeader(pkt)
	got, err := rule.Unpack(Body(pkt, h), h.Seq)
	if err != nil || !bytes.Equal(got, wg) {
		t.Fatal("контрольный пример не распаковался")
	}
	// Маска для №1: 1 × 0x9E3779B1.
	if m := uint32(1) * maskMultiplier; binary.BigEndian.Uint32([]byte{0x9e, 0x37, 0x79, 0xb1}) != m {
		t.Fatal("маска")
	}
}

// Сколько стоит обработка одного большого пакета (1382 байта — самый большой
// пакет WireGuard при MTU 1350) правилом с реверсом — самым дорогим.
// Запуск: go test -run XXX -bench . -benchmem
func BenchmarkSealData(b *testing.B) {
	keys := DeriveKeys(testPSK())
	wg := wgPacket(4, 1382)
	rule := Rule{HeaderRange, JunkRandom, true}
	b.SetBytes(int64(len(wg)))
	for i := 0; i < b.N; i++ {
		SealData(keys.ClientToServer, Header{Rule: 1, Session: 1, Seq: uint32(i + 1)}, rule, wg)
	}
}

// Проверка тега и распаковка — то, что делает получатель.
func BenchmarkOpenData(b *testing.B) {
	keys := DeriveKeys(testPSK())
	rule := Rule{HeaderRange, JunkRandom, true}
	pkt, _ := SealData(keys.ClientToServer, Header{Rule: 1, Session: 1, Seq: 1}, rule, wgPacket(4, 1382))
	buf := make([]byte, len(pkt))
	b.SetBytes(1382)
	for i := 0; i < b.N; i++ {
		copy(buf, pkt) // Unpack работает на месте — каждый раз берём исходный пакет
		h, _ := ParseHeader(buf)
		if !Verify(keys.ClientToServer, buf) {
			b.Fatal("тег не сошёлся")
		}
		if _, err := rule.Unpack(Body(buf, h), h.Seq); err != nil {
			b.Fatal(err)
		}
	}
}
