// obfs_test.go — проверки протокола-обёртки. Запуск: go test -v ./...
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"
)

// Размеры, характерные для WireGuard: 148 — Handshake Initiation,
// 92 — Handshake Response, 64 — Cookie Reply, 32 — keepalive (пустой
// Transport Data), 1452 — самый большой Transport Data при MTU 1420.
var wgSizes = []int{1, 32, 64, 92, 148, 1452}

// testKey — ключ для тестов: байты 0x00..0x1f. Тот же, что в контрольном
// примере SPEC.md.
var testKey = func() []byte {
	k := make([]byte, KeySize)
	for i := range k {
		k[i] = byte(i)
	}
	return k
}()

func mustObfuscator(t *testing.T, key []byte, jmin, jmax int) *Obfuscator {
	t.Helper()
	o, err := NewObfuscator(key, jmin, jmax)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func randomKey(t *testing.T) []byte {
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

// fakeWG делает пакет, похожий на WireGuard: первый байт — тип сообщения,
// следующие три — нули (поле reserved). Именно эти байты ищет DPI.
func fakeWG(size int, msgType byte) []byte {
	p := make([]byte, size)
	for i := range p {
		p[i] = byte(i * 7)
	}
	p[0] = msgType
	if size >= 4 {
		p[1], p[2], p[3] = 0, 0, 0
	}
	return p
}

// Упаковали → распаковали → получили ровно исходный пакет.
func TestRoundTrip(t *testing.T) {
	o := mustObfuscator(t, testKey, 0, 63)
	for _, size := range wgSizes {
		orig := fakeWG(size, 1)
		wire, err := o.Wrap(orig)
		if err != nil {
			t.Fatalf("Wrap(%d байт): %v", size, err)
		}
		got, _, err := o.Unwrap(wire)
		if err != nil {
			t.Fatalf("Unwrap(%d байт): %v", size, err)
		}
		if !bytes.Equal(got, orig) {
			t.Fatalf("размер %d: после распаковки пакет не совпал с исходным", size)
		}
	}
}

// Длина на проводе = 49 + длина исходного пакета + добивка, добивка в
// [Jmin, Jmax], и за много пакетов встречаются все её значения.
func TestPaddingLength(t *testing.T) {
	const jmin, jmax = 8, 63
	o := mustObfuscator(t, testKey, jmin, jmax)
	seen := map[int]bool{}
	for i := 0; i < 5000; i++ {
		wire, err := o.Wrap(fakeWG(148, 1))
		if err != nil {
			t.Fatal(err)
		}
		pad := len(wire) - FixedOverhead - 148
		if pad < jmin || pad > jmax {
			t.Fatalf("добивка %d байт вне диапазона [%d, %d]", pad, jmin, jmax)
		}
		seen[pad] = true
	}
	// 5000 попыток на 56 вариантов: не встретить все — практически невозможно.
	if len(seen) != jmax-jmin+1 {
		t.Fatalf("встретилось только %d разных длин добивки из %d", len(seen), jmax-jmin+1)
	}
}

// Jmin == Jmax == 0 — допустимо: пакет без добивки.
func TestNoPadding(t *testing.T) {
	o := mustObfuscator(t, testKey, 0, 0)
	wire, err := o.Wrap(fakeWG(92, 2))
	if err != nil {
		t.Fatal(err)
	}
	if len(wire) != FixedOverhead+92 {
		t.Fatalf("при Jmin=Jmax=0 ожидали %d байт, получили %d", FixedOverhead+92, len(wire))
	}
}

// Главное свойство: на проводе нет ничего узнаваемого. Одинаковые пакеты
// WireGuard дают разные nonce, ни один пакет не похож на сообщение WireGuard,
// а байты принимают самые разные значения.
func TestNoSignature(t *testing.T) {
	o := mustObfuscator(t, testKey, 0, 63)
	nonces := map[string]bool{}
	firstByte := map[byte]bool{}
	cipherFirst := map[byte]bool{}
	for i := 0; i < 2000; i++ {
		wire, err := o.Wrap(fakeWG(148, 1)) // один и тот же Handshake Initiation
		if err != nil {
			t.Fatal(err)
		}
		n := string(wire[:NonceSize])
		if nonces[n] {
			t.Fatal("nonce повторился")
		}
		nonces[n] = true
		if looksLikeWireGuard(wire[:4], len(wire)) {
			t.Fatalf("пакет на проводе похож на сообщение WireGuard: начало % x, длина %d", wire[:4], len(wire))
		}
		firstByte[wire[0]] = true
		cipherFirst[wire[NonceSize]] = true // первый байт шифротекста
	}
	// 2000 случайных байтов покрывают почти все возможные значения.
	if len(firstByte) < 200 || len(cipherFirst) < 200 {
		t.Fatalf("байты слишком однообразны: первый байт — %d вариантов, первый байт шифротекста — %d вариантов",
			len(firstByte), len(cipherFirst))
	}
}

// Правило Р-6 по случаям: какие сочетания «первые байты + длина пакета»
// считаются похожими на WireGuard. Таблица совпадает с тем, что показывает
// Wireshark на подогнанных пакетах (scripts/wireshark-heuristic.sh).
func TestLooksLikeWireGuard(t *testing.T) {
	zeros := []byte{0, 0, 0}
	junk := []byte{0xaa, 0x00, 0xbb} // поле reserved не нулевое
	cases := []struct {
		first    byte
		reserved []byte
		wireLen  int
		want     bool
	}{
		{1, junk, 148, true},   // Initiation: тип и длина, нули не нужны
		{1, zeros, 149, false}, // длина не та
		{2, junk, 92, true},    // Response: тип и длина
		{2, zeros, 93, false},
		{3, zeros, 64, true}, // Cookie Reply: тип, длина и нули
		{3, junk, 64, false},
		{3, zeros, 65, false},
		{4, zeros, 200, true}, // Data: тип, нули, длина не меньше 32
		{4, zeros, 32, true},
		{4, zeros, 31, false},
		{4, junk, 200, false},
		{0, zeros, 148, false}, // 0 и 5 — не типы WireGuard
		{5, zeros, 148, false},
	}
	for _, c := range cases {
		head := append([]byte{c.first}, c.reserved...)
		if got := looksLikeWireGuard(head, c.wireLen); got != c.want {
			t.Errorf("начало % x, длина %d: получили %v, ожидали %v", head, c.wireLen, got, c.want)
		}
	}
}

// Правило Р-6 в деле. Подбираем пакет и добивку так, чтобы на проводе вышло
// ровно 148 байт (длина Handshake Initiation) или ровно 92 (Handshake
// Response). У таких пакетов первый байт не должен совпасть с типом именно
// этого сообщения, а остальные значения 1..4 остаются разрешёнными — в
// отличие от прежнего правила «первый байт никогда не 1..4».
func TestWrapAvoidsWireGuardLookalike(t *testing.T) {
	cases := []struct {
		name      string
		payload   int  // длина пакета WireGuard
		pad       int  // длина добивки (Jmin = Jmax)
		wireLen   int  // что получится на проводе: 49 + payload + pad
		forbidden byte // тип сообщения WireGuard с такой длиной
	}{
		{"148 байт на проводе", 92, 7, 148, 1},
		{"92 байта на проводе", 32, 11, 92, 2},
	}
	for _, c := range cases {
		o := mustObfuscator(t, testKey, c.pad, c.pad)
		seen := map[byte]int{}
		// 20000 пакетов: каждое значение первого байта ожидается ~78 раз, так
		// что «ни разу не встретилось» случайностью не объяснить.
		for i := 0; i < 20000; i++ {
			wire, err := o.Wrap(fakeWG(c.payload, 2))
			if err != nil {
				t.Fatal(err)
			}
			if len(wire) != c.wireLen {
				t.Fatalf("%s: получилось %d байт", c.name, len(wire))
			}
			seen[wire[0]]++
		}
		if seen[c.forbidden] != 0 {
			t.Errorf("%s: первый байт %d встретился %d раз — пакет приняли бы за WireGuard",
				c.name, c.forbidden, seen[c.forbidden])
		}
		for b := byte(1); b <= 4; b++ {
			if b != c.forbidden && seen[b] == 0 {
				t.Errorf("%s: первый байт %d не встретился ни разу, хотя запрещён только %d", c.name, b, c.forbidden)
			}
		}
	}
}

// Метки времени одного отправителя строго растут, даже если пакеты идут
// быстрее, чем тикают часы.
func TestTimestampsGrow(t *testing.T) {
	o := mustObfuscator(t, testKey, 0, 0)
	var last int64
	for i := 0; i < 10000; i++ {
		wire, _ := o.Wrap([]byte{4})
		_, ts, err := o.Unwrap(wire)
		if err != nil {
			t.Fatal(err)
		}
		if ts <= last {
			t.Fatalf("метка времени не выросла: %d после %d", ts, last)
		}
		last = ts
	}
}

// Всё, что не упаковано нашим ключом, отвергается: короткие пакеты, мусор
// любой длины, пакет с изменённым битом, пакет с чужим ключом.
func TestUnwrapRejects(t *testing.T) {
	o := mustObfuscator(t, testKey, 0, 63)
	good, _ := o.Wrap(fakeWG(148, 1))

	garbage := make([]byte, 300)
	rand.Read(garbage)

	flipped := append([]byte(nil), good...)
	flipped[len(flipped)/2] ^= 0x01 // один бит посередине

	stranger := mustObfuscator(t, randomKey(t), 0, 63)
	foreign, _ := stranger.Wrap(fakeWG(148, 1))

	cases := []struct {
		name   string
		packet []byte
		want   error
	}{
		{"пустой", nil, ErrTooShort},
		{"49 байт", make([]byte, 49), ErrTooShort},
		{"300 байт случайного мусора", garbage, ErrAuth},
		{"изменён один бит", flipped, ErrAuth},
		{"чужой ключ", foreign, ErrAuth},
	}
	for _, c := range cases {
		if _, _, err := o.Unwrap(c.packet); !errors.Is(err, c.want) {
			t.Errorf("%s: ожидали ошибку %q, получили %v", c.name, c.want, err)
		}
	}
	if _, err := o.Wrap(nil); err != ErrEmptyPacket {
		t.Errorf("Wrap(пусто): ожидали %q, получили %v", ErrEmptyPacket, err)
	}
}

// Неверные параметры отвергаются при создании.
func TestBadParams(t *testing.T) {
	for _, p := range []struct{ jmin, jmax int }{{-1, 10}, {10, 5}, {0, 256}} {
		if _, err := NewObfuscator(testKey, p.jmin, p.jmax); err == nil {
			t.Errorf("диапазон %+v должен быть отвергнут", p)
		}
	}
	for _, s := range []string{"", "secret", "AAECAwQ="} { // пусто, пароль, 5 байт
		if _, err := ParsePSK(s); err == nil {
			t.Errorf("PSK %q должен быть отвергнут", s)
		}
	}
	if k, err := ParsePSK(specPSK); err != nil || !bytes.Equal(k, testKey) {
		t.Errorf("PSK из SPEC.md не разобрался: %v", err)
	}
}

// Контрольный пример из SPEC.md (раздел «Контрольный пример»). Проверяет
// упаковку и распаковку байт в байт. Ожидаемый пакет посчитан независимой
// реализацией XChaCha20-Poly1305 на Python (см. SPEC.md), так что тест
// подтверждает: код делает ровно то, что написано в спецификации.
func TestSpecVector(t *testing.T) {
	o := mustObfuscator(t, testKey, 0, 255)
	nonce, _ := hex.DecodeString("404142434445464748494a4b4c4d4e4f5051525354555657")
	payload := []byte{0x01, 0x00, 0x00, 0x00}

	wire := o.seal(nonce, 1, 3, payload)
	if got := hex.EncodeToString(wire); got != specVectorWire {
		t.Fatalf("упаковка не совпала с SPEC.md:\nполучили %s\nожидали  %s", got, specVectorWire)
	}
	got, ts, err := o.Unwrap(wire)
	if err != nil || ts != 1 || !bytes.Equal(got, payload) {
		t.Fatalf("распаковка контрольного примера: %x, ts=%d, %v", got, ts, err)
	}
}

// Значения из SPEC.md.
const (
	specPSK        = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	specVectorWire = "404142434445464748494a4b4c4d4e4f5051525354555657" + // nonce
		"d4390570d0e079178cf587beaf9c6592" + // шифротекст (16 байт)
		"c759a8ae499f467adace7be6aaa0aedc" // тег Poly1305
)

// Сколько стоит обёртка одного пакета. Запуск: go test -bench . -run '^$'
// Размер 1360 байт — самый большой пакет WireGuard при MTU туннеля 1328.
// Результат нужен для раздела «Замер» в README: шифрование занимает около
// микросекунды на пакет и на фоне системных вызовов почти не заметно.
func BenchmarkWrap(b *testing.B) {
	o, _ := NewObfuscator(testKey, 0, 63)
	payload := fakeWG(1360, 4)
	b.SetBytes(int64(len(payload)))
	for i := 0; i < b.N; i++ {
		if _, err := o.Wrap(payload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkUnwrap(b *testing.B) {
	o, _ := NewObfuscator(testKey, 0, 63)
	wire, _ := o.Wrap(fakeWG(1360, 4))
	buf := make([]byte, len(wire))
	b.SetBytes(1360)
	for i := 0; i < b.N; i++ {
		copy(buf, wire) // Unwrap расшифровывает на месте, поэтому каждый раз берём копию
		if _, _, err := o.Unwrap(buf); err != nil {
			b.Fatal(err)
		}
	}
}
