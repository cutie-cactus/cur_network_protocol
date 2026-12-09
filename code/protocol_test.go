// protocol_test.go — тесты формата пакета, ключей, шифра и правил
// (SPEC, разделы 3–6, 10).
package main

import (
	"bytes"
	"encoding/base64"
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
}{{1, 148}, {2, 92}, {3, 64}, {4, 32}, {4, 128}, {4, 1359}}

func TestHeaderRoundTrip(t *testing.T) {
	keys := DeriveKeys(testPSK())
	// Служебные пакеты — под шифром; заголовок открыт и защищён тегом.
	for typ := TypeChange; typ <= TypeReset; typ++ {
		h := Header{Type: typ, Session: 0xDEADBEEF, Seq: 0x01020304}
		pkt := SealControl(keys.ClientToServer.AEAD, h, []byte{1, 2, 3, 4}, 0, MaxJunk)
		got, err := ParseHeader(pkt)
		if err != nil {
			t.Fatalf("%v: %v", typ, err)
		}
		if got.Type != typ || got.Session != h.Session || got.Seq != h.Seq || got.Phase != 0 {
			t.Fatalf("заголовок %+v, а записывали %+v", got, h)
		}
		body, err := OpenAEAD(keys.ClientToServer.AEAD, pkt, nil)
		if err != nil || !bytes.Equal(body, []byte{1, 2, 3, 4}) {
			t.Fatalf("%v: тело %x, ошибка %v", typ, body, err)
		}
		// Первый байт — 0x31…0x34: никогда не 1–4, эвристика WireGuard не сработает.
		if pkt[0] != 0x30|byte(typ) {
			t.Fatalf("первый байт %#x", pkt[0])
		}
	}
	// ДАННЫЕ: бит фазы.
	for phase := uint8(0); phase <= 1; phase++ {
		pkt, err := SealData(keys.ServerToClient, Header{Session: 7, Seq: 9}, phase, Rule{HeaderConst, JunkFixed, false}, wgPacket(4, 32))
		if err != nil {
			t.Fatal(err)
		}
		h, err := ParseHeader(pkt)
		if err != nil || h.Type != TypeData || h.Phase != phase || pkt[0] != 0x30|phase<<3 {
			t.Fatalf("фаза %d: заголовок %+v, байт %#x, %v", phase, h, pkt[0], err)
		}
	}
}

func TestParseHeaderRejects(t *testing.T) {
	keys := DeriveKeys(testPSK())
	good := SealControl(keys.ClientToServer.AEAD, Header{Type: TypeChange, Seq: 1}, []byte{1, 1, 1, 0}, 0, 0)
	cases := map[string][]byte{
		"короткий":            good[:Overhead-1],
		"старшие биты 0010":   append([]byte{0x21}, good[1:]...),
		"тип 5":               append([]byte{0x35}, good[1:]...),
		"фаза у служебного":   append([]byte{0x39}, good[1:]...),
		"заголовок WireGuard": append([]byte{0x01, 0, 0, 0}, good[4:]...),
	}
	for name, pkt := range cases {
		if _, err := ParseHeader(pkt); err == nil {
			t.Errorf("%s: пакет принят", name)
		}
	}
}

// Любой изменённый байт — проверка не проходит (тег Poly1305; заголовок
// защищён как дополнительные данные).
func TestTagDetectsTampering(t *testing.T) {
	keys := DeriveKeys(testPSK())
	rule := Rule{HeaderRange, JunkRandom, true}
	pkt, err := SealData(keys.ClientToServer, Header{Session: 5, Seq: 9}, 1, rule, wgPacket(1, 148))
	if err != nil {
		t.Fatal(err)
	}
	h, _ := ParseHeader(pkt)
	if _, err := OpenData(keys.ClientToServer, h, rule, pkt, nil); err != nil {
		t.Fatalf("свой пакет не открылся: %v", err)
	}
	for i := range pkt {
		bad := bytes.Clone(pkt)
		bad[i] ^= 0x01
		hb, err := ParseHeader(bad)
		if err != nil {
			continue // испорчен первый байт — пакет даже не разобран
		}
		if _, err := OpenData(keys.ClientToServer, hb, rule, bad, nil); err == nil {
			t.Fatalf("изменён байт %d — пакет всё равно принят", i)
		}
	}
}

// Ключи направлений разные: пакет клиента не проходит проверку ключом
// сервера («отражение»), чужой PSK — тоже.
func TestKeysDirectionsAndOtherPSK(t *testing.T) {
	keys := DeriveKeys(testPSK())
	if bytes.Equal(keys.ClientToServer.raw, keys.ServerToClient.raw) {
		t.Fatal("ключи направлений совпали")
	}
	other := DeriveKeys(bytes.Repeat([]byte{0x55}, KeySize))
	pkt, _ := SealData(keys.ClientToServer, Header{Session: 1, Seq: 1}, 0, Rule{HeaderConst, JunkFixed, false}, wgPacket(1, 148))
	if Authentic(keys.ServerToClient, pkt, nil) || Authentic(other.ClientToServer, pkt, nil) {
		t.Fatal("пакет прошёл проверку чужим ключом")
	}
	if !Authentic(keys.ClientToServer, pkt, nil) {
		t.Fatal("свой пакет не прошёл проверку")
	}
}

// Снаружи пакет — заголовок и случайные байты: ни подменённого начала пакета
// WireGuard, ни мусора, ни его длины. Два пакета с одним и тем же содержимым
// на проводе разные (случайный nonce).
func TestCipherHidesBody(t *testing.T) {
	keys := DeriveKeys(testPSK())
	rule := Rule{HeaderConst, JunkFixed, false}
	wg := wgPacket(1, 148)
	a, _ := SealData(keys.ClientToServer, Header{Session: 1, Seq: 1}, 0, rule, wg)
	b, _ := SealData(keys.ClientToServer, Header{Session: 1, Seq: 1}, 0, rule, wg)
	if len(a) != Overhead+148+fixedJunk[1] {
		t.Fatalf("длина %d", len(a))
	}
	if bytes.Equal(a[HeaderSize:], b[HeaderSize:]) {
		t.Fatal("одинаковое содержимое дало одинаковые байты на проводе")
	}
	// З1 заменяет «01 00 00 00» постоянным 9E3D52A7 — под шифром его не видно.
	if bytes.Contains(a, []byte{0x9E, 0x3D, 0x52, 0xA7}) || bytes.Contains(a, wg[4:20]) {
		t.Fatal("в пакете видно содержимое тела")
	}
}

// Все 18 правил на всех видах сообщений WireGuard: распаковка возвращает
// исходный пакет байт в байт, мусор — по своей стратегии, первые 4 байта
// под шифром уже подменены.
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
				pkt, err := SealData(keys.ServerToClient, Header{Session: 42, Seq: seq}, 1, rule, wg)
				if err != nil {
					t.Fatalf("%v: %v", rule, err)
				}
				h, err := ParseHeader(pkt)
				if err != nil {
					t.Fatalf("%v: заголовок не разобран: %v", rule, err)
				}
				// Мусор по стратегии (SPEC, 6.2).
				j := len(pkt) - Overhead - w.size
				switch {
				case j < 0 || j > MaxJunk:
					t.Fatalf("%v: мусора %d", rule, j)
				case rule.Junk == JunkFixed && j != fixedJunk[w.t]:
					t.Fatalf("%v: М1 для типа %d дал %d", rule, w.t, j)
				case rule.Junk == JunkAlign && len(pkt)%64 != 0:
					t.Fatalf("%v: М3 дал длину %d, не кратную 64", rule, len(pkt))
				}
				// Под шифром начало тела уже не исходный заголовок WireGuard.
				body, err := OpenAEAD(keys.ServerToClient.AEAD, pkt, nil)
				if err != nil {
					t.Fatal(err)
				}
				start := body[:4]
				if rule.Reverse {
					start = []byte{body[len(body)-1], body[len(body)-2], body[len(body)-3], body[len(body)-4]}
				}
				if bytes.Equal(start, wg[:4]) {
					t.Fatalf("%v, №%d: первые 4 байта не подменены: %x", rule, seq, start)
				}
				got, err := OpenData(keys.ServerToClient, h, rule, pkt, nil)
				if err != nil || !bytes.Equal(got, wg) {
					t.Fatalf("%v, тип %d, %d байт, №%d: распаковано %d байт (ошибка %v)", rule, w.t, w.size, seq, len(got), err)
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
	if _, err := SealData(DeriveKeys(testPSK()).ClientToServer, Header{}, 0, Rule{HeaderConst, JunkFixed, false}, []byte{4, 0, 0, 1, 9, 9}); err == nil {
		t.Error("упакован пакет с ненулевым байтом 3")
	}
}

func TestParseRuleAndAllow(t *testing.T) {
	cases := map[string]Rule{
		"range align reverse": {HeaderRange, JunkAlign, true},
		"mask fixed":          {HeaderMask, JunkFixed, false},
		"const random":        {HeaderConst, JunkRandom, false},
	}
	for text, want := range cases {
		if r, err := ParseRule(text); err != nil || r != want {
			t.Fatalf("%q: %v %v", text, r, err)
		}
		if want.Words() != text {
			t.Fatalf("Words: %q, ожидалось %q", want.Words(), text)
		}
	}
	// cipher — больше не часть правила: шифр у всех пакетов (Р-37).
	for _, bad := range []string{"", "range", "range xxx", "zzz align", "range align back", "range align cipher", "range align reverse cipher", "a b c d"} {
		if _, err := ParseRule(bad); err == nil {
			t.Errorf("%q принято", bad)
		}
	}
	a, err := parseAllow("const fixed random")
	if err != nil {
		t.Fatal(err)
	}
	if !a.Allows(Rule{HeaderConst, JunkRandom, false}) || a.Allows(Rule{HeaderConst, JunkRandom, true}) ||
		a.Allows(Rule{HeaderMask, JunkFixed, false}) {
		t.Fatal("allow работает неверно")
	}
	if _, err := parseAllow("reverse"); err == nil {
		t.Error("allow без стратегий принят")
	}
	if _, err := parseAllow("const fixed cipher"); err == nil {
		t.Error("allow со словом cipher принят")
	}
	if n, r, err := DecodeRule([]byte{7, 2, 3, 1}); err != nil || n != 7 || r != (Rule{HeaderRange, JunkAlign, true}) {
		t.Fatalf("DecodeRule: %d %v %v", n, r, err)
	}
	for _, bad := range [][]byte{{1, 0, 1, 0}, {1, 1, 4, 0}, {1, 1, 1, 2}, {1, 1, 1}, {1, 1, 1, 0, 0}} {
		if _, _, err := DecodeRule(bad); err == nil {
			t.Errorf("DecodeRule(%v) принято", bad)
		}
	}
}

// Контрольный пример из SPEC.md, раздел 10. Те же байты получает независимая
// реализация scripts/spec-vector.py.
const (
	specVectorAeadCS = "32e34a06a0db73168e93ec24905428427309a86087d8f429ed1dacb1dd626f55"
	specVectorData   = "380102030400000001404142434445464748494a4b4c4d4e4f5051525354555657202977cd1891f8c490787f5c5a808f191215da854ad4d7c8ac83258c29c6471a0c60980353f99a6a541cb35f70"
	specVectorChange = "310102030400000002404142434445464748494a4b4c4d4e4f50515253545556572c80df67b0447faadb8f5ab926018ede4c3ca129cc"
)

func TestSpecVector(t *testing.T) {
	savedNonce := nonceFill
	nonceFill = func(b []byte) { // в примере nonce известный: 40 41 … 57
		for i := range NonceSize {
			b[i] = byte(0x40 + i)
		}
	}
	defer func() { nonceFill = savedNonce }()

	psk, _ := base64.StdEncoding.DecodeString("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
	keys := DeriveKeys(psk)
	k := keys.ClientToServer

	// 1. ДАННЫЕ по правилу №1 = З3 М1 Р (фаза 1).
	wg, _ := hex.DecodeString("04000000a0a1a2a3a4a5a6a7a8a9aaab")
	rule := Rule{HeaderMask, JunkFixed, true}
	data, err := SealData(k, Header{Session: 0x01020304, Seq: 1}, 1, rule, wg)
	if err != nil {
		t.Fatal(err)
	}
	// 2. СМЕНА: предлагается правило №2 = З2 М3 −, мусора 0 байт (в жизни у
	// СМЕНЫ мусора не меньше 4; для примера — без мусора).
	change := SealControl(k.AEAD, Header{Type: TypeChange, Session: 0x01020304, Seq: 2}, EncodeRule(2, Rule{HeaderRange, JunkAlign, false}), 0, 0)

	t.Logf("K_aead_cs = %x", k.raw)
	t.Logf("ДАННЫЕ = %x", data)
	t.Logf("СМЕНА  = %x", change)
	if hex.EncodeToString(k.raw) != specVectorAeadCS ||
		hex.EncodeToString(data) != specVectorData || hex.EncodeToString(change) != specVectorChange {
		t.Fatal("контрольный пример не совпал со SPEC.md")
	}
	// И обратно.
	h, _ := ParseHeader(data)
	if got, err := OpenData(k, h, rule, data, nil); err != nil || !bytes.Equal(got, wg) {
		t.Fatal("ДАННЫЕ контрольного примера не распаковались")
	}
	body, err := OpenAEAD(k.AEAD, change, nil)
	if err != nil {
		t.Fatal("СМЕНА контрольного примера не открылась")
	}
	if n, r, err := DecodeRule(body); err != nil || n != 2 || r != (Rule{HeaderRange, JunkAlign, false}) {
		t.Fatalf("тело СМЕНЫ: %d %v %v", n, r, err)
	}
}

// Сколько стоит обработка одного большого пакета (1359 байт — самый большой
// пакет WireGuard при MTU 1327) самым дорогим правилом — с реверсом.
// Запуск: go test -run XXX -bench . -benchmem
func BenchmarkSealData(b *testing.B) {
	keys := DeriveKeys(testPSK())
	wg := wgPacket(4, 1359)
	rule := Rule{HeaderRange, JunkRandom, true}
	b.SetBytes(int64(len(wg)))
	for i := 0; i < b.N; i++ {
		SealData(keys.ClientToServer, Header{Session: 1, Seq: uint32(i + 1)}, 1, rule, wg)
	}
}

// Проверка подлинности, расшифровка и распаковка — то, что делает получатель.
func BenchmarkOpenData(b *testing.B) {
	keys := DeriveKeys(testPSK())
	rule := Rule{HeaderRange, JunkRandom, true}
	pkt, _ := SealData(keys.ClientToServer, Header{Session: 1, Seq: 1}, 1, rule, wgPacket(4, 1359))
	scratch := make([]byte, maxUDP)
	b.SetBytes(1359)
	for i := 0; i < b.N; i++ {
		h, _ := ParseHeader(pkt)
		if _, err := OpenData(keys.ClientToServer, h, rule, pkt, scratch); err != nil {
			b.Fatal(err)
		}
	}
}
