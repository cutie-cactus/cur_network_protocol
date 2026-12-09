// rules.go — правила упаковки пакета WireGuard: подмена первых 4 байт
// («смена имени»), мусор («смена размера») и реверс. Стратегии зашиты в код и
// одинаковы у клиента, сервера и диссектора Wireshark; по сети согласуется
// только то, какая комбинация действует сейчас (SPEC, раздел 6; Р-22). Шифр —
// не часть правила: под шифром каждый пакет (Р-37).
//
// Порядок у отправителя: подмена → реверс → мусор → шифрование. У приёмника —
// обратный: проверка тега и расшифровка, мусор отрезается по длине, потом
// снимается реверс, потом восстанавливаются первые 4 байта.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	mrand "math/rand/v2"
	"strings"
)

// HeaderStrategy — стратегия подмены первых 4 байт пакета WireGuard (З1–З3).
type HeaderStrategy uint8

const (
	HeaderConst HeaderStrategy = 1 // З1: постоянное значение для каждого типа
	HeaderRange HeaderStrategy = 2 // З2: случайное значение из диапазона типа
	HeaderMask  HeaderStrategy = 3 // З3: XOR с маской от номера пакета
)

// JunkStrategy — стратегия мусора (М1–М3).
type JunkStrategy uint8

const (
	JunkFixed  JunkStrategy = 1 // М1: постоянная длина для каждого типа
	JunkRandom JunkStrategy = 2 // М2: случайная длина 0–63
	JunkAlign  JunkStrategy = 3 // М3: дополнить пакет до кратного 64
)

// Rule — правило упаковки: какая подмена, какой мусор, есть ли реверс.
type Rule struct {
	Header  HeaderStrategy
	Junk    JunkStrategy
	Reverse bool
}

// Константы стратегий (SPEC, таблица в разделе 6.1). Индекс — тип сообщения
// WireGuard T (1–4), нулевой элемент не используется.
var (
	// З1: на что заменяются «T 00 00 00». Значения произвольные, главное —
	// разные и не похожие на заголовок WireGuard.
	constHeaders = [5]uint32{0, 0x9E3D52A7, 0x47C1E80B, 0xD26F3B94, 0x5BA8F01E}

	// З2: диапазоны значений. Тип определяется по старшим 4 битам: 1, 2, 3 —
	// рукопожатие, ответ, cookie; 4…F — данные. Данных больше всего, поэтому
	// им отдано 3/4 всех значений.
	rangeLow  = [5]uint32{0, 0x10000000, 0x20000000, 0x30000000, 0x40000000}
	rangeHigh = [5]uint32{0, 0x1FFFFFFF, 0x2FFFFFFF, 0x3FFFFFFF, 0xFFFFFFFF}

	// М1: сколько мусора добавлять к каждому типу.
	fixedJunk = [5]int{0, 40, 24, 8, 12}
)

// maskMultiplier — множитель маски З3: 2³²/φ (φ — золотое сечение),
// «мультипликативный хеш Кнута». Соседние номера пакетов дают сильно разные
// маски. Число нечётное, поэтому разные номера дают разные маски, а номер 1 и
// дальше — никогда не нулевую (номера пакетов начинаются с 1).
const maskMultiplier = 0x9E3779B1

// junkAlign — до кратного чему выравнивает М3.
const junkAlign = 64

var (
	ErrNotWireGuard = errors.New("не пакет WireGuard: первый байт не 1–4 или за ним не три нуля")
	ErrBadHeader    = errors.New("первые 4 байта не восстанавливаются выбранной стратегией подмены")
	ErrBadRule      = errors.New("неверное правило")
)

// Valid — допустимы ли значения стратегий (по сети может прийти что угодно).
func (r Rule) Valid() bool {
	return r.Header >= HeaderConst && r.Header <= HeaderMask &&
		r.Junk >= JunkFixed && r.Junk <= JunkAlign
}

// EncodeRule — тело СМЕНЫ (SPEC, раздел 5): номер правила и его 3 части. Тело
// служебного пакета под шифром — со стороны не видно ни номера, ни правила (Р-34).
func EncodeRule(num uint8, r Rule) []byte {
	return []byte{num, byte(r.Header), byte(r.Junk), b2u(r.Reverse)}
}

func b2u(b bool) byte {
	if b {
		return 1
	}
	return 0
}

// EncodeAnswer — тело ПРИНЯТО и ОТКАЗА: номер и правило, как в СМЕНЕ, и номер
// пакета той СМЕНЫ, на которую отвечаем. По нему клиент узнаёт ответ на свою
// СМЕНУ, не полагаясь на то, что номера пакетов сервера только растут, — как
// номер подтверждения в TCP (Р-36).
func EncodeAnswer(num uint8, r Rule, changeSeq uint32) []byte {
	return binary.BigEndian.AppendUint32(EncodeRule(num, r), changeSeq)
}

// DecodeAnswer читает тело ПРИНЯТО или ОТКАЗА.
func DecodeAnswer(b []byte) (num uint8, r Rule, changeSeq uint32, err error) {
	if len(b) != answerBody {
		return 0, Rule{}, 0, ErrBadRule
	}
	num, r, err = DecodeRule(b[:ruleBody])
	return num, r, binary.BigEndian.Uint32(b[ruleBody:]), err
}

// DecodeRule читает номер и правило из тела СМЕНЫ.
func DecodeRule(b []byte) (uint8, Rule, error) {
	if len(b) != ruleBody || b[3] > 1 {
		return 0, Rule{}, ErrBadRule
	}
	r := Rule{Header: HeaderStrategy(b[1]), Junk: JunkStrategy(b[2]), Reverse: b[3] == 1}
	if !r.Valid() {
		return 0, Rule{}, ErrBadRule
	}
	return b[0], r, nil
}

// Слова, которыми стратегии записываются в конфиге и в логах.
var (
	headerNames = map[HeaderStrategy]string{HeaderConst: "const", HeaderRange: "range", HeaderMask: "mask"}
	junkNames   = map[JunkStrategy]string{JunkFixed: "fixed", JunkRandom: "random", JunkAlign: "align"}
)

// String — запись правила словами, как в конфиге: «range align reverse».
// Рядом в скобках — короткая запись из документации: «З2 М3 Р».
func (r Rule) String() string {
	short := fmt.Sprintf("З%d М%d ", r.Header, r.Junk)
	if r.Reverse {
		short += "Р"
	} else {
		short += "−"
	}
	return r.Words() + " (" + short + ")"
}

// Words — правило словами, как в конфиге и в журнале ключей: «range align reverse».
func (r Rule) Words() string {
	s := headerNames[r.Header] + " " + junkNames[r.Junk]
	if r.Reverse {
		s += " reverse"
	}
	return s
}

// ParseRule разбирает правило из конфига: стратегия подмены, стратегия мусора
// и, если нужен, reverse.
func ParseRule(s string) (Rule, error) {
	words := strings.Fields(s)
	if len(words) < 2 || len(words) > 3 {
		return Rule{}, fmt.Errorf("правило %q: нужно «подмена мусор [reverse]», например «range random»", s)
	}
	var r Rule
	for h, name := range headerNames {
		if words[0] == name {
			r.Header = h
		}
	}
	for j, name := range junkNames {
		if words[1] == name {
			r.Junk = j
		}
	}
	rest := words[2:]
	if len(rest) > 0 && rest[0] == "reverse" {
		r.Reverse, rest = true, rest[1:]
	}
	if len(rest) > 0 {
		return Rule{}, fmt.Errorf("правило %q: после стратегий может быть только reverse", s)
	}
	if !r.Valid() {
		return Rule{}, fmt.Errorf("правило %q: подмена — const, range или mask; мусор — fixed, random или align", s)
	}
	return r, nil
}

// AllRules — все 18 комбинаций (3 × 3 × 2). Из них клиент выбирает новое правило.
func AllRules() []Rule {
	var rules []Rule
	for h := HeaderConst; h <= HeaderMask; h++ {
		for j := JunkFixed; j <= JunkAlign; j++ {
			rules = append(rules, Rule{h, j, false}, Rule{h, j, true})
		}
	}
	return rules
}

// wgType проверяет, что пакет — сообщение WireGuard, и возвращает его тип:
// первый байт 1–4, за ним три нуля (SPEC, раздел 6). Ровно этот признак
// ищут детекторы WireGuard.
func wgType(wg []byte) (uint8, error) {
	if len(wg) < 4 || wg[0] < 1 || wg[0] > 4 || wg[1] != 0 || wg[2] != 0 || wg[3] != 0 {
		return 0, ErrNotWireGuard
	}
	return wg[0], nil
}

// JunkLen — сколько мусора добавить к пакету WireGuard типа t длиной wgLen
// (SPEC, раздел 6.2). Результат всегда 0…63.
func (r Rule) JunkLen(t uint8, wgLen int) int {
	switch r.Junk {
	case JunkFixed:
		return fixedJunk[t]
	case JunkRandom:
		return mrand.IntN(MaxJunk + 1) // равномерно, без перекоса
	default: // JunkAlign
		// Длина пакета на проводе N = 50 + L + J должна стать кратной 64.
		return (junkAlign - (Overhead+wgLen)%junkAlign) % junkAlign
	}
}

// replaceHeader — шаг 1 у отправителя: значение, которым заменяются первые
// 4 байта «T 00 00 00».
func (r Rule) replaceHeader(t uint8, seq uint32) uint32 {
	switch r.Header {
	case HeaderConst:
		return constHeaders[t]
	case HeaderRange:
		// Uint32N даёт равномерное число 0…n-1 без перекоса (в отличие от
		// «случайное % n»: там младшие значения выпадали бы чаще).
		return rangeLow[t] + mrand.Uint32N(rangeHigh[t]-rangeLow[t]+1)
	default: // HeaderMask
		return uint32(t)<<24 ^ seq*maskMultiplier // умножение по модулю 2³² само
	}
}

// restoreType — шаг 3 у приёмника: по 4 байтам v узнать тип WireGuard T.
func (r Rule) restoreType(v uint32, seq uint32) (uint8, error) {
	switch r.Header {
	case HeaderConst:
		for t := uint8(1); t <= 4; t++ {
			if constHeaders[t] == v {
				return t, nil
			}
		}
	case HeaderRange:
		switch top := v >> 28; { // старшие 4 бита
		case top == 0:
			// 0x0…: такого диапазона нет
		case top <= 3:
			return uint8(top), nil
		default:
			return 4, nil
		}
	case HeaderMask:
		x := v ^ seq*maskMultiplier
		if t := uint8(x >> 24); t >= 1 && t <= 4 && x&0x00FFFFFF == 0 {
			return t, nil
		}
	}
	return 0, ErrBadHeader
}

// Pack — шаги 1 и 2 у отправителя: пишет в body (длина = длине пакета
// WireGuard) пакет wg с подменённым началом и, если надо, перевёрнутый.
// Мусор добавляет SealAEAD (protocol.go).
func (r Rule) Pack(body, wg []byte, seq uint32) {
	copy(body, wg)
	binary.BigEndian.PutUint32(body[:4], r.replaceHeader(wg[0], seq))
	if r.Reverse {
		reverse(body)
	}
}

// Unpack — обратные шаги у приёмника: снимает реверс и восстанавливает
// первые 4 байта. Работает на месте, в том же срезе body.
func (r Rule) Unpack(body []byte, seq uint32) ([]byte, error) {
	if len(body) < 4 {
		return nil, ErrNotWireGuard
	}
	if r.Reverse {
		reverse(body)
	}
	t, err := r.restoreType(binary.BigEndian.Uint32(body[:4]), seq)
	if err != nil {
		return nil, err
	}
	body[0], body[1], body[2], body[3] = t, 0, 0, 0
	return body, nil
}

// reverse переворачивает срез на месте: первый байт меняется с последним,
// второй с предпоследним и так далее до середины. Чтобы было быстрее, крайние
// куски берутся по 8 байт: кусок с начала, перевёрнутый (bits.ReverseBytes64),
// встаёт в конец, а кусок с конца — в начало. Так шагов в 8 раз меньше; по
// одному байту реверс большого пакета стоил столько же, сколько шифрование.
// Остаток в середине (меньше 16 байт) переворачивается по байту.
func reverse(b []byte) {
	i, j := 0, len(b) // переворачиваем окно b[i:j]
	for j-i >= 16 {
		head := binary.LittleEndian.Uint64(b[i:])
		tail := binary.LittleEndian.Uint64(b[j-8:])
		binary.LittleEndian.PutUint64(b[i:], bits.ReverseBytes64(tail))
		binary.LittleEndian.PutUint64(b[j-8:], bits.ReverseBytes64(head))
		i, j = i+8, j-8
	}
	for j--; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
}

// SealData собирает пакет ДАННЫЕ: пакет WireGuard wg, упакованный правилом
// rule и зашифрованный; phase — фаза правила (чётность его номера, Р-33). Длину
// мусора выбирает стратегия мусора.
func SealData(k DirKeys, h Header, phase uint8, rule Rule, wg []byte) ([]byte, error) {
	t, err := wgType(wg)
	if err != nil {
		return nil, err
	}
	h.Type, h.Phase = TypeData, phase
	return SealAEAD(k.AEAD, h, len(wg), rule.JunkLen(t, len(wg)), func(body []byte) { rule.Pack(body, wg, h.Seq) }), nil
}

// OpenData проверяет тег и расшифровывает пакет ДАННЫЕ, потом распаковывает
// его правилом rule. Расшифровка — в scratch (см. OpenAEAD).
func OpenData(k DirKeys, h Header, rule Rule, pkt, scratch []byte) ([]byte, error) {
	body, err := OpenAEAD(k.AEAD, pkt, scratch)
	if err != nil {
		return nil, err
	}
	return rule.Unpack(body, h.Seq)
}

// Authentic — подлинный ли пакет, когда правило неизвестно (сессия незнакома
// серверу, SPEC 7.1, или стороны разошлись): шифр от правила не зависит, так
// что достаточно проверить тег. Пакет не портит: расшифровка идёт в scratch.
func Authentic(k DirKeys, pkt, scratch []byte) bool {
	_, err := OpenAEAD(k.AEAD, pkt, scratch)
	return err == nil
}

// allowSet — какие стратегии разрешает сервер (параметр allow, SPEC, 7.3).
type allowSet struct {
	header  map[HeaderStrategy]bool
	junk    map[JunkStrategy]bool
	reverse bool
}

// allowAll — по умолчанию разрешено всё.
func allowAll() allowSet {
	a := allowSet{header: map[HeaderStrategy]bool{}, junk: map[JunkStrategy]bool{}, reverse: true}
	for h := range headerNames {
		a.header[h] = true
	}
	for j := range junkNames {
		a.junk[j] = true
	}
	return a
}

// parseAllow разбирает список слов: const range mask fixed random align reverse.
func parseAllow(s string) (allowSet, error) {
	a := allowSet{header: map[HeaderStrategy]bool{}, junk: map[JunkStrategy]bool{}}
	for _, w := range strings.Fields(s) {
		found := false
		for h, name := range headerNames {
			if w == name {
				a.header[h], found = true, true
			}
		}
		for j, name := range junkNames {
			if w == name {
				a.junk[j], found = true, true
			}
		}
		if w == "reverse" {
			a.reverse, found = true, true
		}
		if !found {
			return a, fmt.Errorf("allow: неизвестное слово %q (допустимы const range mask fixed random align reverse)", w)
		}
	}
	if len(a.header) == 0 || len(a.junk) == 0 {
		return a, errors.New("allow: нужна хотя бы одна стратегия подмены и одна стратегия мусора")
	}
	return a, nil
}

// Allows — разрешено ли правило. Правило без реверса разрешено, если разрешены
// его стратегии; с реверсом — только если разрешён и он.
func (a allowSet) Allows(r Rule) bool {
	return a.header[r.Header] && a.junk[r.Junk] && (!r.Reverse || a.reverse)
}

func (a allowSet) String() string {
	var words []string
	for h := HeaderConst; h <= HeaderMask; h++ {
		if a.header[h] {
			words = append(words, headerNames[h])
		}
	}
	for j := JunkFixed; j <= JunkAlign; j++ {
		if a.junk[j] {
			words = append(words, junkNames[j])
		}
	}
	if a.reverse {
		words = append(words, "reverse")
	}
	return strings.Join(words, " ")
}
