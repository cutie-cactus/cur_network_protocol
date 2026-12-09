// protocol.go — формат пакета obfs: заголовок, типы сообщений, ключи и шифр.
// Как преобразуется сам пакет WireGuard (подмена, мусор, реверс) — в rules.go.
// Описание формата — SPEC.md, разделы 3–5; решения — DECISIONS.md (номера Р-N
// в комментариях).
//
// Все пакеты, и ДАННЫЕ, и служебные, — под шифром XChaCha20-Poly1305 (Р-37):
//
//	[ заголовок 9 ][ nonce 24 ][ шифротекст: J 1 | тело L | мусор J ][ тег Poly1305 16 ]
//
// Заголовок открыт, но защищён тегом (это «дополнительные данные» AEAD):
//
//	[ тип и фаза 1 ][ сессия 4 ][ номер пакета 4 ]
//
// Номера правила в заголовке нет: правило известно сторонам заранее, из
// согласования, а в пакете ДАННЫЕ стоит только бит фазы — чётный или нечётный
// номер у правила, которым он упакован (Р-33). Версии в заголовке тоже нет: она
// зашита в ключи, пакет другой версии просто не пройдёт проверку (Р-32). Длины
// мусора в заголовке нет: она под шифром, иначе по ней восстанавливалась бы
// длина пакета WireGuard (Р-37).
package main

import (
	"crypto/cipher"   // интерфейс AEAD (шифрование + проверка подлинности)
	"crypto/hmac"     // HMAC — для вывода ключей из PresharedKey
	"crypto/rand"     // криптографический генератор случайных байтов ОС
	"crypto/sha256"   // хеш-функция SHA-256 для HMAC
	"encoding/binary" // запись и чтение чисел в байты (big-endian)
	"errors"
	"fmt"
	mrand "math/rand/v2" // равномерные случайные числа в диапазоне (длина мусора)

	"golang.org/x/crypto/chacha20poly1305" // XChaCha20-Poly1305 (Р-35, Р-37)
)

const (
	HeaderSize = 9                           // заголовок: 1 + 4 + 4
	TagSize    = 16                          // тег Poly1305
	NonceSize  = chacha20poly1305.NonceSizeX // = 24: случайный nonce пакета
	MaxJunk    = 63                          // отправитель кладёт мусора не больше (SPEC, 6.2)

	// Overhead — сколько добавляет пакет, не считая мусора: заголовок, nonce,
	// байт длины мусора под шифром, тег.
	Overhead = HeaderSize + NonceSize + 1 + TagSize // = 50
	// MaxOverhead — больше всего добавляет пакет с самым длинным мусором. По
	// нему считается MTU (Р-10).
	MaxOverhead = Overhead + MaxJunk // = 113

	KeySize    = 32 // PresharedKey WireGuard и все ключи obfs — по 32 байта
	ruleBody   = 4  // тело СМЕНЫ: номер правила и 3 его части
	answerBody = 8  // тело ПРИНЯТО и ОТКАЗА: то же и номер пакета СМЕНЫ, на которую ответ (Р-36)
	// changeMinJunk — мусора в СМЕНЕ не меньше 4 байт: тогда СМЕНА не короче
	// самого короткого ответа на неё (тело ответа на 4 байта длиннее), и
	// повтором записанной СМЕНЫ нельзя получить ответ длиннее запроса (Р-36).
	changeMinJunk = answerBody - ruleBody
)

// Первый байт заголовка (SPEC, раздел 4):
//
//	биты 7..4 — всегда 0011: байт всегда 0x30…0x3F, никогда не 1–4, поэтому
//	            эвристика WireGuard на пакет obfs не срабатывает (как «Fixed Bit» в QUIC);
//	бит 3     — фаза: чётный (0) или нечётный (1) номер правила; только у ДАННЫХ;
//	биты 2..0 — тип сообщения.
const (
	fixedBits = 0x30
	fixedMask = 0xF0
	phaseBit  = 0x08
	typeMask  = 0x07
)

// MsgType — тип сообщения (SPEC, раздел 5).
type MsgType uint8

const (
	TypeData   MsgType = 0 // ДАННЫЕ: пакет WireGuard, упакованный правилом
	TypeChange MsgType = 1 // СМЕНА: клиент предлагает новое правило
	TypeAccept MsgType = 2 // ПРИНЯТО: сервер согласен
	TypeReject MsgType = 3 // ОТКАЗ: сервер не согласен
	TypeReset  MsgType = 4 // СБРОС: сервер не знает такую сессию или стороны разошлись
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
	Phase   uint8  // фаза правила (0 или 1), только у ДАННЫХ
	Session uint32 // номер сессии
	Seq     uint32 // номер пакета отправителя в сессии
}

// Ошибки разбора входящего пакета. Это не аварии: такие пакеты просто
// выбрасываются (мусор, сканер портов, подделка, чужой ключ).
var (
	ErrTooShort   = errors.New("пакет короче минимального")
	ErrNotObfs    = errors.New("первый байт не 0x30–0x34 и не 0x38: это не пакет obfs")
	ErrBadJunkLen = errors.New("длина мусора больше, чем осталось байт")
	ErrAuth       = errors.New("тег не сошёлся (чужой ключ, подделка или мусор)")
)

// ---- ключи ----

// DirKeys — ключ одного направления.
type DirKeys struct {
	AEAD cipher.AEAD
	raw  []byte // сам ключ — для журнала ключей Wireshark (Р-34)
}

// Keys — ключи одного абонента, по направлениям (SPEC, раздел 3). Ключи
// направлений разные, поэтому пакет, «отражённый» отправителю, не пройдёт
// проверку: клиент проверяет ключом сервера (Р-27).
type Keys struct {
	ClientToServer DirKeys
	ServerToClient DirKeys
}

// DeriveKeys получает ключи из PresharedKey пира WireGuard. Сам PresharedKey
// не используем: им уже пользуется WireGuard в своём рукопожатии, а один ключ
// на два разных протокола — плохая практика. HMAC с разными строками-метками
// даёт из одного ключа независимые (Р-26). В метках — версия протокола: ключи
// другой версии другие, и её пакеты не пройдут проверку (Р-32).
func DeriveKeys(psk []byte) Keys {
	dir := func(name string) DirKeys {
		key := hmacSum(psk, []byte("obfs v4 aead "+name))
		aead, _ := chacha20poly1305.NewX(key) // ключ всегда 32 байта — ошибки нет
		return DirKeys{AEAD: aead, raw: key}
	}
	return Keys{ClientToServer: dir("client->server"), ServerToClient: dir("server->client")}
}

func hmacSum(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// ---- заголовок ----

// ParseHeader проверяет формат и читает заголовок. Подлинность здесь НЕ
// проверяется: чтобы выбрать ключ и способ проверки, сначала нужно по номеру
// сессии найти сессию (SPEC, раздел 8).
func ParseHeader(pkt []byte) (Header, error) {
	if len(pkt) < Overhead {
		return Header{}, ErrTooShort
	}
	b := pkt[0]
	t := MsgType(b & typeMask)
	// Старшие 4 бита — всегда 0011; тип — от 0 до 4; бит фазы — только у ДАННЫХ.
	if b&fixedMask != fixedBits || t > TypeReset || (t != TypeData && b&phaseBit != 0) {
		return Header{}, ErrNotObfs
	}
	h := Header{
		Type:    t,
		Session: binary.BigEndian.Uint32(pkt[1:5]),
		Seq:     binary.BigEndian.Uint32(pkt[5:9]),
	}
	if b&phaseBit != 0 {
		h.Phase = 1
	}
	return h, nil
}

// putHeader пишет заголовок в первые 9 байт пакета.
func putHeader(pkt []byte, h Header) {
	pkt[0] = fixedBits | uint8(h.Type)
	if h.Phase == 1 {
		pkt[0] |= phaseBit
	}
	binary.BigEndian.PutUint32(pkt[1:5], h.Session)
	binary.BigEndian.PutUint32(pkt[5:9], h.Seq)
}

// ---- шифр ----

// SealAEAD собирает пакет под шифром XChaCha20-Poly1305 (Р-35, Р-37):
//
//	[ заголовок 9 ][ nonce 24 ][ шифротекст: J | тело | J нулей ][ тег 16 ]
//
// Длина мусора и сам мусор лежат под шифром: снаружи не видно ни длины пакета
// WireGuard, ни того, сколько добавлено. Мусор — нули: после шифрования они
// неотличимы от случайных байтов. Заголовок — «дополнительные данные» AEAD:
// он открыт, но защищён тегом.
func SealAEAD(aead cipher.AEAD, h Header, bodyLen int, junk int, fill func(body []byte)) []byte {
	plainLen := 1 + bodyLen + junk
	pkt := make([]byte, HeaderSize+NonceSize, Overhead+bodyLen+junk)
	putHeader(pkt, h)
	nonceFill(pkt[HeaderSize:])
	// Открытый текст собираем прямо в хвосте будущего пакета: Seal шифрует на
	// месте и дописывает тег — без лишних копий.
	plain := pkt[len(pkt) : len(pkt)+plainLen]
	plain[0] = byte(junk)
	fill(plain[1 : 1+bodyLen])
	clear(plain[1+bodyLen:])
	return aead.Seal(pkt, pkt[HeaderSize:HeaderSize+NonceSize], plain, pkt[:HeaderSize])
}

// OpenAEAD проверяет тег и расшифровывает пакет под шифром; возвращает тело.
// Расшифровка идёт в scratch — многоразовый буфер того, кто принимает пакеты
// (nil — в новый). Не на месте: если тег не сошёлся, Open затирает то, куда
// расшифровывал, а пакет ещё может понадобиться — сервер перебором ключей
// узнаёт по нему абонента (SPEC, 7.7).
func OpenAEAD(aead cipher.AEAD, pkt []byte, scratch []byte) ([]byte, error) {
	if len(pkt) < Overhead {
		return nil, ErrTooShort
	}
	ct := pkt[HeaderSize+NonceSize:]
	var dst []byte
	if scratch != nil {
		dst = scratch[:0]
	}
	plain, err := aead.Open(dst, pkt[HeaderSize:HeaderSize+NonceSize], ct, pkt[:HeaderSize])
	if err != nil {
		return nil, ErrAuth
	}
	junk := int(plain[0])
	if junk > len(plain)-1 {
		return nil, ErrBadJunkLen
	}
	return plain[1 : len(plain)-junk], nil
}

// SealControl собирает служебный пакет (СМЕНА, ПРИНЯТО, ОТКАЗ, СБРОС). Под
// шифром его тело: правило, о котором договариваются, со стороны не видно
// (Р-34). Мусор — случайный, от minJunk до
// maxJunk (и не больше 63): ответ сервера не должен быть длиннее запроса (Р-31,
// Р-36), а СМЕНА — короче ответа на неё.
func SealControl(aead cipher.AEAD, h Header, body []byte, minJunk, maxJunk int) []byte {
	h.Phase = 0
	lo := max(minJunk, 0)
	hi := min(max(maxJunk, lo), MaxJunk)
	junk := lo + mrand.IntN(hi-lo+1)
	return SealAEAD(aead, h, len(body), junk, func(b []byte) { copy(b, body) })
}

// ---- случайные данные ----

// nonceFill — случайный nonce. Переменная, а не прямой вызов, — чтобы тест
// контрольного примера мог подставить известные байты.
var nonceFill = func(b []byte) { rand.Read(b[:NonceSize]) }

// RandomSessionID — случайный номер сессии (SPEC, 7.1).
func RandomSessionID() uint32 {
	var b [4]byte
	rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}
