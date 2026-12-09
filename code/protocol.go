// protocol.go — формат пакета obfs: заголовок, типы сообщений, ключи и тег
// подлинности. Как преобразуется сам пакет WireGuard (подмена, мусор, реверс) —
// в rules.go. Описание формата — SPEC.md, разделы 3–5; решения — DECISIONS.md
// (номера Р-N в комментариях).
//
// Пакет на проводе:
//
//	[ вер/тип 1 ][ правило 1 ][ сессия 4 ][ номер пакета 4 ][ длина мусора 1 ][ тело L ][ мусор J ][ тег 16 ]
//	 \__________________________ заголовок, 11 байт ________________________/
//
// Заголовок открытый: протокол задекларирован, и Wireshark с нашим диссектором
// разбирает его по полям (Р-21). Тег — HMAC-SHA256 от всего, что перед ним:
// без ключа пакет нельзя ни подделать, ни изменить (Р-27).
package main

import (
	"crypto/hmac"     // HMAC — код подлинности сообщения на основе хеш-функции
	"crypto/rand"     // криптографический генератор случайных байтов ОС
	"crypto/sha256"   // хеш-функция SHA-256 для HMAC
	"encoding/binary" // запись и чтение чисел в байты (big-endian)
	"errors"
	"fmt"
	"hash"
	mrand "math/rand/v2" // равномерные случайные числа в диапазоне (длина мусора)
	"sync"
)

const (
	// Version — версия протокола, старшие 4 бита первого байта. 3 — третья
	// редакция обёртки (первая — формат из ТЗ, вторая — «всё под шифром»).
	Version = 3

	HeaderSize    = 11                      // заголовок: 1 + 1 + 4 + 4 + 1
	TagSize       = 16                      // тег: первые 16 байт HMAC-SHA256
	FixedOverhead = HeaderSize + TagSize    // = 27: столько байт добавляется всегда
	MaxJunk       = 63                      // отправитель кладёт мусора не больше (SPEC, 6.2)
	MaxOverhead   = FixedOverhead + MaxJunk // = 90: для расчёта MTU (Р-10)

	KeySize  = 32 // PresharedKey WireGuard — 32 байта
	ruleBody = 3  // тело СМЕНЫ, ПРИНЯТО и ОТКАЗА: подмена, мусор, реверс
)

// MsgType — тип сообщения, младшие 4 бита первого байта (SPEC, раздел 5).
type MsgType uint8

const (
	TypeData   MsgType = 0 // ДАННЫЕ: пакет WireGuard, упакованный правилом
	TypeChange MsgType = 1 // СМЕНА: клиент предлагает новое правило
	TypeAccept MsgType = 2 // ПРИНЯТО: сервер согласен
	TypeReject MsgType = 3 // ОТКАЗ: сервер не согласен
	TypeReset  MsgType = 4 // СБРОС: сервер не знает такую сессию
)

func (t MsgType) String() string {
	switch t {
	case TypeData:
		return "ДАННЫЕ"
	case TypeChange:
		return "СМЕНА"
	case TypeAccept:
		return "ПРИНЯТО"
	case TypeReject:
		return "ОТКАЗ"
	case TypeReset:
		return "СБРОС"
	}
	return fmt.Sprintf("тип %d", uint8(t))
}

// Header — поля заголовка пакета.
type Header struct {
	Type    MsgType
	Rule    uint8  // номер правила (смысл зависит от типа, SPEC, раздел 5)
	Session uint32 // номер сессии
	Seq     uint32 // номер пакета отправителя в сессии
	JunkLen uint8  // длина мусора
}

// Ошибки разбора входящего пакета. Это не аварии: такие пакеты просто
// выбрасываются (мусор, сканер портов, подделка, чужой ключ).
var (
	ErrTooShort   = errors.New("пакет короче минимального (27 байт)")
	ErrNotObfs    = errors.New("первый байт не 0x30–0x34: это не пакет obfs")
	ErrBadJunkLen = errors.New("длина мусора больше, чем осталось байт")
	ErrAuth       = errors.New("тег не сошёлся (чужой ключ, подделка или мусор)")
)

// Keys — ключи одного абонента, по одному на направление (SPEC, раздел 3).
// Ключи разные, поэтому пакет, отправленный клиентом и «отражённый» ему же
// обратно, не пройдёт проверку: клиент проверяет ключом сервера (Р-27).
type Keys struct {
	ClientToServer *MACKey // K_cs: им клиент подписывает, сервер проверяет
	ServerToClient *MACKey // K_sc: наоборот
}

// MACKey — ключ HMAC вместе с запасом готовых вычислителей HMAC на этом ключе.
// hmac.New на каждый пакет заново готовит ключ и выделяет память — это больше
// половины времени обработки пакета. Готовый вычислитель достаточно сбросить
// (Reset). Запас — sync.Pool: каждая горутина берёт свой вычислитель и
// возвращает его, так что один ключ безопасно использовать из нескольких горутин.
type MACKey struct {
	raw  []byte    // сам ключ, 32 байта
	pool sync.Pool // элементы — *macState
}

// macState — вычислитель HMAC и место под результат, чтобы не выделять память.
type macState struct {
	h   hash.Hash
	sum [sha256.Size]byte
}

func newMACKey(raw []byte) *MACKey {
	k := &MACKey{raw: raw}
	k.pool.New = func() any { return &macState{h: hmac.New(sha256.New, raw)} }
	return k
}

// DeriveKeys получает ключи направлений из PresharedKey пира WireGuard.
// Сам PresharedKey не используем: им уже пользуется WireGuard в своём
// рукопожатии, а один ключ на два разных протокола — плохая практика.
// HMAC с разными строками-метками даёт из одного ключа независимые (Р-26).
func DeriveKeys(psk []byte) Keys {
	return Keys{
		ClientToServer: newMACKey(hmacSum(psk, []byte("obfs v3 client->server"))),
		ServerToClient: newMACKey(hmacSum(psk, []byte("obfs v3 server->client"))),
	}
}

func hmacSum(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// tag считает тег для байтов пакета до тега и пишет его в out: первые 16 байт
// HMAC-SHA256. 16 байт (128 бит) — как у тегов Poly1305 и AES-GCM: подобрать
// такой тег перебором нельзя. Целиком (32 байта) — лишние 16 байт в каждом пакете.
func (k *MACKey) tag(data, out []byte) {
	st := k.pool.Get().(*macState)
	st.h.Reset()
	st.h.Write(data)
	st.h.Sum(st.sum[:0])
	copy(out, st.sum[:TagSize])
	k.pool.Put(st)
}

// ParseHeader проверяет формат и читает заголовок. Тег здесь НЕ проверяется:
// чтобы выбрать ключ, сервер сначала смотрит номер сессии (SPEC, раздел 8).
func ParseHeader(pkt []byte) (Header, error) {
	if len(pkt) < FixedOverhead {
		return Header{}, ErrTooShort
	}
	// Старшие 4 бита — версия, младшие — тип. Неизвестная версия или тип —
	// значит это не наш пакет.
	if pkt[0]>>4 != Version || pkt[0]&0x0F > uint8(TypeReset) {
		return Header{}, ErrNotObfs
	}
	h := Header{
		Type:    MsgType(pkt[0] & 0x0F),
		Rule:    pkt[1],
		Session: binary.BigEndian.Uint32(pkt[2:6]),
		Seq:     binary.BigEndian.Uint32(pkt[6:10]),
		JunkLen: pkt[10],
	}
	// Мусор должен поместиться между заголовком и тегом.
	if int(h.JunkLen) > len(pkt)-FixedOverhead {
		return Header{}, ErrBadJunkLen
	}
	return h, nil
}

// Verify проверяет тег пакета ключом key. hmac.Equal сравнивает за постоянное
// время: по времени ответа нельзя узнать, сколько байт тега совпало.
func Verify(key *MACKey, pkt []byte) bool {
	if len(pkt) < FixedOverhead {
		return false
	}
	n := len(pkt) - TagSize
	var want [TagSize]byte
	key.tag(pkt[:n], want[:])
	return hmac.Equal(pkt[n:], want[:])
}

// Body возвращает тело пакета: всё между заголовком и мусором. Заголовок
// должен быть уже разобран ParseHeader (длина мусора проверена).
func Body(pkt []byte, h Header) []byte {
	return pkt[HeaderSize : len(pkt)-TagSize-int(h.JunkLen)]
}

// Seal собирает пакет: заголовок, тело (его кладёт fill), мусор, тег.
// bodyLen — длина тела, fill пишет тело в отведённый ему срез. Так пакет
// собирается в одном буфере, без лишних копий.
func Seal(key *MACKey, h Header, bodyLen int, fill func(body []byte)) []byte {
	n := FixedOverhead + bodyLen + int(h.JunkLen)
	pkt := make([]byte, n)
	pkt[0] = Version<<4 | uint8(h.Type)
	pkt[1] = h.Rule
	binary.BigEndian.PutUint32(pkt[2:6], h.Session)
	binary.BigEndian.PutUint32(pkt[6:10], h.Seq)
	pkt[10] = h.JunkLen
	if fill != nil {
		fill(pkt[HeaderSize : HeaderSize+bodyLen])
	}
	junkFill(pkt[HeaderSize+bodyLen : n-TagSize])
	key.tag(pkt[:n-TagSize], pkt[n-TagSize:])
	return pkt
}

// SealControl собирает служебный пакет (СМЕНА, ПРИНЯТО, ОТКАЗ, СБРОС).
// Мусор у служебных пакетов всегда случайный 0–63, независимо от правила:
// так у них нет постоянной длины (SPEC, раздел 5).
func SealControl(key *MACKey, h Header, body []byte) []byte {
	return sealControlJunk(key, h, body, MaxJunk)
}

// sealControlJunk — то же, но мусора не больше maxJunk байт. Нужен СБРОСУ: он
// не должен быть длиннее пакета, на который отвечает (Р-31).
func sealControlJunk(key *MACKey, h Header, body []byte, maxJunk int) []byte {
	h.JunkLen = uint8(mrand.IntN(min(maxJunk, MaxJunk) + 1))
	return Seal(key, h, len(body), func(b []byte) { copy(b, body) })
}

// junkFill заполняет мусор. Мусор — случайные байты. Не нули: шифра у тела
// больше нет, и нули были бы видны как есть (SPEC, 6.2). Переменная, а не
// прямой вызов — чтобы тест контрольного примера мог подставить известные байты.
var junkFill = func(b []byte) { rand.Read(b) }

// RandomSessionID — случайный номер сессии (SPEC, 7.1).
func RandomSessionID() uint32 {
	var b [4]byte
	rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}
