// obfs.go — протокол-обёртка: превращает пакет WireGuard в «случайные байты»
// случайной длины и обратно. Формат описан в SPEC.md, обоснование каждого
// решения — в DECISIONS.md (номера Р-N в комментариях ниже).
//
// Пакет на проводе:
//
//	[ nonce: 24 байта ][ шифротекст: 9 + L + P байт ][ тег: 16 байт ]
//
// Под шифром лежит:
//
//	[ метка времени: 8 ][ длина добивки P: 1 ][ пакет WireGuard: L ][ добивка: P нулей ]
//
// Секретность самих данных обеспечивает WireGuard. Наше шифрование нужно,
// чтобы:
//   - на проводе не было ни одного узнаваемого байта (тип сообщения
//     WireGuard, нули, длина добивки) — Р-4, Р-6, Р-7;
//   - подделку и мусор можно было отличить от своих пакетов и выбросить,
//     не пропуская к WireGuard и не меняя адрес собеседника — Р-4, Р-8.
package main

import (
	"crypto/cipher"   // интерфейс AEAD (шифрование + проверка подлинности)
	"crypto/rand"     // криптографический генератор случайных чисел ОС
	"encoding/base64" // PSK записывается в base64, как ключи WireGuard
	"encoding/binary" // запись/чтение чисел в байты
	"errors"          // создание ошибок
	"fmt"             // форматирование сообщений
	"sync"            // мьютекс для монотонной метки времени
	"time"            // текущее время для метки

	"golang.org/x/crypto/chacha20poly1305" // XChaCha20-Poly1305 (Р-4, Р-5)
)

const (
	// NonceSize — nonce XChaCha20-Poly1305: 24 байта. С таким длинным nonce
	// его можно просто брать случайным для каждого пакета (Р-5).
	NonceSize = chacha20poly1305.NonceSizeX // = 24

	// TagSize — тег аутентификации Poly1305 в конце пакета.
	TagSize = chacha20poly1305.Overhead // = 16

	// innerHeader — служебная часть под шифром: метка времени (8) + длина добивки (1).
	innerHeader = 8 + 1

	// FixedOverhead — сколько байт обёртка добавляет всегда, без учёта добивки.
	FixedOverhead = NonceSize + innerHeader + TagSize // = 49

	// MaxJunk — длина добивки хранится в одном байте.
	MaxJunk = 255

	// KeySize — длина ключа: 32 байта (256 бит).
	KeySize = chacha20poly1305.KeySize
)

// Ошибки разбора входящего пакета. Это не аварии: такие пакеты просто
// выбрасываются (мусор, сканер портов, подделка, чужой ключ).
var (
	ErrTooShort    = errors.New("пакет короче минимального (50 байт)")
	ErrAuth        = errors.New("пакет не прошёл проверку подлинности (чужой ключ, подделка или мусор)")
	ErrBadPadding  = errors.New("длина добивки больше, чем осталось данных")
	ErrEmptyPacket = errors.New("нет полезной нагрузки")
)

// Obfuscator — упаковка и распаковка пакетов. Безопасен для использования из
// нескольких горутин: AEAD не хранит состояния, а метку времени защищает мьютекс.
// В реле Wrap в каждом процессе вызывает одна горутина (у клиента forwardLoop,
// у сервера backwardLoop), так что мьютекс страховочный: он нужен, чтобы тип
// нельзя было сломать неосторожным использованием, и без состязания почти
// ничего не стоит.
type Obfuscator struct {
	aead cipher.AEAD // XChaCha20-Poly1305 с нашим ключом
	jmin int         // минимальная длина добивки
	jmax int         // максимальная длина добивки

	mu     sync.Mutex
	lastTS int64 // последняя выданная метка времени (чтобы метки только росли)
}

// ParsePSK разбирает общий ключ: 32 байта в base64 — ровно такой выдаёт
// `wg genpsk` (Р-9). Пароли не принимаем: их можно подобрать перебором.
func ParsePSK(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("PSK не задан: нужен -psk или переменная OBFS_PSK (сгенерировать: wg genpsk)")
	}
	key, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(key) != KeySize {
		return nil, fmt.Errorf("PSK должен быть %d случайными байтами в base64 (как выдаёт wg genpsk)", KeySize)
	}
	return key, nil
}

// NewObfuscator проверяет параметры и готовит шифр.
func NewObfuscator(key []byte, jmin, jmax int) (*Obfuscator, error) {
	// Диапазон добивки должен быть корректным и помещаться в один байт.
	if jmin < 0 || jmax > MaxJunk || jmin > jmax {
		return nil, fmt.Errorf("неверный диапазон добивки: нужно 0 <= Jmin <= Jmax <= %d, получено Jmin=%d Jmax=%d",
			MaxJunk, jmin, jmax)
	}
	// NewX — именно X-вариант (24-байтный nonce), а не обычный New (12 байт).
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("неверный ключ: %w", err)
	}
	return &Obfuscator{aead: aead, jmin: jmin, jmax: jmax}, nil
}

// Overhead — максимальное число байтов, которое обёртка добавляет к пакету.
// Нужно для расчёта MTU (Р-10, SPEC.md, раздел про MTU).
func (o *Obfuscator) Overhead() int {
	return FixedOverhead + o.jmax
}

// Wrap упаковывает пакет WireGuard (payload) в пакет для провода.
// Каждый вызов даёт новый nonce, новую длину добивки и новую метку времени,
// поэтому два одинаковых пакета WireGuard на проводе выглядят как два
// независимых набора случайных байтов: совпадений между ними не больше, чем
// между любыми случайными данными.
func (o *Obfuscator) Wrap(payload []byte) ([]byte, error) {
	if len(payload) == 0 {
		return nil, ErrEmptyPacket // WireGuard пустых пакетов не шлёт
	}
	padLen, err := o.randomPadLen()
	if err != nil {
		return nil, err
	}

	// Длина пакета на проводе известна ещё до шифрования: она не зависит от
	// содержимого, только от длины пакета WireGuard и выбранной добивки.
	wireLen := FixedOverhead + len(payload) + padLen

	var nonce [NonceSize]byte
	// Свежий случайный nonce для каждого пакета (Р-5). Nonce стоит в самом
	// начале пакета, поэтому его первые байты — это первые байты пакета на
	// проводе. Случайные байты изредка могут сложиться в заголовок сообщения
	// WireGuard: нужный тип в байте 0 при подходящей длине пакета. Такой пакет
	// детектор WireGuard (например, эвристика Wireshark) принял бы за настоящий.
	// Поэтому проверяем получившееся начало и, если оно похоже на WireGuard,
	// берём другой nonce (Р-6). Случается это очень редко, см. looksLikeWireGuard.
	for {
		if _, err := rand.Read(nonce[:]); err != nil {
			return nil, fmt.Errorf("не удалось получить случайный nonce: %w", err)
		}
		if !looksLikeWireGuard(nonce[:4], wireLen) {
			break
		}
	}
	return o.seal(nonce[:], o.nextTimestamp(), padLen, payload), nil
}

// seal собирает пакет из уже выбранных nonce, метки времени и длины добивки.
// Вынесено из Wrap, чтобы тест мог проверить упаковку на контрольном примере
// из SPEC.md с заранее известными значениями (в Wrap они случайные).
func (o *Obfuscator) seal(nonce []byte, ts int64, padLen int, payload []byte) []byte {
	plainLen := innerHeader + len(payload) + padLen
	// Один буфер под весь пакет: nonce + открытый текст + место под тег.
	out := make([]byte, NonceSize+plainLen+TagSize)
	copy(out, nonce)

	// Открытый текст собираем прямо в буфере, сразу после nonce. Срез в Go —
	// это «окно» в тот же массив, поэтому запись в plain пишет в out.
	plain := out[NonceSize : NonceSize+plainLen]
	binary.BigEndian.PutUint64(plain[0:8], uint64(ts)) // метка времени (Р-8)
	plain[8] = byte(padLen)                            // длина добивки (Р-7)
	copy(plain[innerHeader:], payload)                 // сам пакет WireGuard
	// Добивка — нули: после шифрования они неотличимы от случайных байтов,
	// а make уже заполнил буфер нулями, так что писать ничего не нужно.

	// Seal шифрует plain и дописывает тег. plain[:0] как место назначения
	// означает «шифровать на месте»: шифротекст ляжет поверх открытого
	// текста, а тег — в оставшиеся 16 байт буфера.
	o.aead.Seal(plain[:0], nonce, plain, nil)
	return out
}

// Unwrap проверяет и распаковывает пакет с провода. Возвращает исходный пакет
// WireGuard и метку времени отправителя. Расшифровка идёт на месте:
// результат указывает внутрь packet.
func (o *Obfuscator) Unwrap(packet []byte) ([]byte, int64, error) {
	// Минимум: nonce + служебная часть + 1 байт данных + тег.
	if len(packet) < FixedOverhead+1 {
		return nil, 0, ErrTooShort
	}
	nonce := packet[:NonceSize]
	sealed := packet[NonceSize:] // шифротекст + тег

	// Open сначала проверяет тег и только потом расшифровывает. Если хоть
	// один бит пакета изменён или ключ другой — ошибка, пакет выбрасываем
	// (Р-4). Так мусор не доходит до WireGuard и не меняет адрес собеседника.
	plain, err := o.aead.Open(sealed[:0], nonce, sealed, nil)
	if err != nil {
		return nil, 0, ErrAuth
	}

	ts := int64(binary.BigEndian.Uint64(plain[0:8]))
	padLen := int(plain[8])
	body := plain[innerHeader:] // пакет WireGuard + добивка
	if padLen > len(body) {
		return nil, 0, ErrBadPadding
	}
	payload := body[:len(body)-padLen] // отрезаем добивку с конца
	if len(payload) == 0 {
		return nil, 0, ErrEmptyPacket
	}
	return payload, ts, nil
}

// nextTimestamp — текущее время в наносекундах, но строго больше предыдущей
// выданной метки. Получатель меняет адрес собеседника только на пакет с более
// свежей меткой, поэтому метки одного отправителя обязаны только расти (Р-8).
func (o *Obfuscator) nextTimestamp() int64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	ts := time.Now().UnixNano()
	if ts <= o.lastTS {
		ts = o.lastTS + 1 // часы не успели сдвинуться — просто +1
	}
	o.lastTS = ts
	return ts
}

// randomPadLen выбирает случайную длину добивки в диапазоне [jmin, jmax] (Р-7).
func (o *Obfuscator) randomPadLen() (int, error) {
	span := o.jmax - o.jmin + 1 // сколько всего вариантов длины (от 1 до 256)
	if span == 1 {
		return o.jmin, nil // диапазон из одного значения — выбирать нечего
	}
	// 4 случайных байта как число 0..2^32-1, остаток от деления на span.
	// При диапазоне по умолчанию 0..63 span = 64, а 2^32 делится на 64 нацело,
	// поэтому все длины строго равновероятны. Для других диапазонов возможен
	// перекос порядка span/2^32 < 10^-7 — для маскировки длин несущественно.
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, fmt.Errorf("не удалось получить случайную длину добивки: %w", err)
	}
	return o.jmin + int(binary.BigEndian.Uint32(b[:])%uint32(span)), nil
}

// Длины сообщений WireGuard, по которым его узнают (Р-6).
const (
	wgInitiationLen = 148 // Handshake Initiation — всегда ровно 148 байт
	wgResponseLen   = 92  // Handshake Response — всегда ровно 92
	wgCookieLen     = 64  // Cookie Reply — всегда ровно 64
	wgMinDataLen    = 32  // Transport Data — не меньше 32 (пустой keepalive)
)

// looksLikeWireGuard отвечает на вопрос: примет ли детектор WireGuard пакет
// длиной wireLen байт, который начинается с четырёх байт head, за настоящее
// сообщение WireGuard (Р-6).
//
// Условие повторяет проверку из Wireshark (packet-wireguard.c, dissect_wg_heur),
// его можно проверить опытом: scripts/wireshark-heuristic.sh.
//   - байт 0 — тип сообщения, от 1 до 4;
//   - длина пакета должна подходить к типу: у типов 1, 2, 3 она фиксирована,
//     у типа 4 (данные) — не меньше 32;
//   - у типов 3 и 4 байты 1..3 (поле reserved) должны быть нулями. У типов 1
//     и 2 Wireshark нули не требует: реализация Cloudflare хранит в этом поле
//     свои данные.
//
// Вероятность, что случайный nonce даст true:
//   - пакет длиной ровно 148 или 92 байта: 1/256 (совпал один байт типа);
//   - пакет любой другой длины: 2^-32 (тип 4 и три нулевых байта).
func looksLikeWireGuard(head []byte, wireLen int) bool {
	reservedIsZero := head[1] == 0 && head[2] == 0 && head[3] == 0
	switch head[0] {
	case 1: // Handshake Initiation
		return wireLen == wgInitiationLen
	case 2: // Handshake Response
		return wireLen == wgResponseLen
	case 3: // Cookie Reply
		return wireLen == wgCookieLen && reservedIsZero
	case 4: // Transport Data
		return wireLen >= wgMinDataLen && reservedIsZero
	}
	return false // любой другой первый байт — точно не WireGuard
}
