// config.go — чтение конфигурации: файл obfs-proxy (что известно заранее:
// адреса, правило 0, интервал смены, разрешённые стратегии) и конфигурация
// WireGuard, откуда берутся абоненты и их ключи (Р-26, Р-28).
//
// Оба файла в одном формате — как конфиг WireGuard: строки «ключ = значение»,
// секции в квадратных скобках, комментарии после #.
package main

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// iniItem — одна строка «ключ = значение».
type iniItem struct {
	key, value string
	line       int // номер строки — для сообщений об ошибках
}

// iniSection — секция: [Interface], [Peer] или безымянная (до первой секции).
type iniSection struct {
	name  string
	items []iniItem
}

// parseINI читает файл формата WireGuard. Ключи сравниваются без учёта
// регистра (так делает и wg), значения — как есть.
func parseINI(path string) ([]iniSection, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	sections := []iniSection{{}} // безымянная секция для строк до первой [..]
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i] // комментарий до конца строки
		}
		line = strings.TrimSpace(line)
		switch {
		case line == "":
			continue
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			sections = append(sections, iniSection{name: strings.ToLower(line[1 : len(line)-1])})
		default:
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				return nil, fmt.Errorf("%s:%d: ожидается «ключ = значение»", path, n)
			}
			s := &sections[len(sections)-1]
			s.items = append(s.items, iniItem{strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v), n})
		}
	}
	return sections, sc.Err()
}

// ---- конфигурация obfs-proxy ----

// ProxyConfig — содержимое файла конфигурации obfs-proxy.
type ProxyConfig struct {
	path string

	Mode            string        // client или server
	Listen          string        // client: куда шлёт WireGuard; server: куда шлют клиенты-прокси
	Server          string        // client: адрес сервера-прокси
	Bind            string        // client: локальный [адрес]:порт для связи с сервером (необязательно)
	WireGuard       string        // server: адрес WireGuard (по умолчанию 127.0.0.1:ListenPort)
	WireGuardConfig string        // путь к конфигурации WireGuard этой машины
	Rule0           Rule          // правило 0 — одинаковое у клиента и сервера
	ChangeInterval  time.Duration // client: как часто менять правило
	Allow           allowSet      // server: какие стратегии разрешены
	SessionTimeout  time.Duration // server: через сколько молчания забыть сессию
	KeyLog          string        // журнал ключей для Wireshark (необязательно, Р-34)
}

// Значения по умолчанию (SPEC, разделы 3 и 7.5).
const (
	defaultRule0          = "range random"
	defaultChangeInterval = 60 * time.Second
	defaultSessionTimeout = 180 * time.Second
)

// LoadProxyConfig читает и проверяет конфиг obfs-proxy.
func LoadProxyConfig(path string) (*ProxyConfig, error) {
	sections, err := parseINI(path)
	if err != nil {
		return nil, err
	}
	c := &ProxyConfig{
		path:           path,
		ChangeInterval: defaultChangeInterval,
		SessionTimeout: defaultSessionTimeout,
		Allow:          allowAll(),
	}
	c.Rule0, _ = ParseRule(defaultRule0)

	for _, s := range sections {
		for _, it := range s.items {
			if err := c.set(it); err != nil {
				return nil, fmt.Errorf("%s:%d: %w", path, it.line, err)
			}
		}
	}
	return c, c.check()
}

// set применяет одну строку конфига.
func (c *ProxyConfig) set(it iniItem) error {
	var err error
	switch it.key {
	case "mode":
		c.Mode = it.value
	case "listen":
		c.Listen = it.value
	case "server":
		c.Server = it.value
	case "bind":
		c.Bind = it.value
	case "wireguard":
		c.WireGuard = it.value
	case "wireguard-config":
		c.WireGuardConfig = c.relPath(it.value)
	case "keylog":
		c.KeyLog = c.relPath(it.value)
	case "rule0":
		c.Rule0, err = ParseRule(it.value)
	case "change-interval":
		c.ChangeInterval, err = time.ParseDuration(it.value)
	case "session-timeout":
		c.SessionTimeout, err = time.ParseDuration(it.value)
	case "allow":
		c.Allow, err = parseAllow(it.value)
	default:
		err = fmt.Errorf("неизвестный параметр %q", it.key)
	}
	return err
}

// relPath — относительный путь считаем от каталога, где лежит сам конфиг:
// тогда файлы стенда работают, откуда бы ни запустили прокси.
func (c *ProxyConfig) relPath(p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(filepath.Dir(c.path), p)
}

// check — проверки, которые зависят от нескольких параметров сразу.
func (c *ProxyConfig) check() error {
	if c.WireGuardConfig == "" {
		return errors.New("не задан wireguard-config — путь к конфигурации WireGuard (оттуда берутся ключи)")
	}
	switch c.Mode {
	case "client":
		if c.Listen == "" || c.Server == "" {
			return errors.New("клиенту нужны listen и server")
		}
		if c.ChangeInterval < time.Second {
			return errors.New("change-interval не может быть меньше 1s")
		}
	case "server":
		if c.Listen == "" {
			return errors.New("серверу нужен listen")
		}
		if c.SessionTimeout <= clientIdleTimeout {
			// Клиент начинает новую сессию после 120 с тишины. Если сервер
			// забывает сессию раньше, вместо тихой смены будут СБРОСЫ (SPEC, 7.5).
			return fmt.Errorf("session-timeout должен быть больше %v", clientIdleTimeout)
		}
		if !c.Allow.Allows(c.Rule0) {
			return fmt.Errorf("правило 0 (%v) использует стратегию, которой нет в allow", c.Rule0)
		}
	default:
		return errors.New("mode должен быть client или server")
	}
	return nil
}

// ---- конфигурация WireGuard ----

// WGPeer — то, что прокси нужно знать о пире WireGuard.
type WGPeer struct {
	PublicKey    string // открытый ключ пира в base64 — имя абонента в логах
	PresharedKey []byte // 32 байта или nil, если не задан
	Endpoint     string // адрес пира, если задан
	AllowedIPs   string // для логов: какие адреса туннеля у абонента
}

// WGConfig — конфигурация WireGuard: порт и пиры.
type WGConfig struct {
	ListenPort int
	Peers      []WGPeer
}

// LoadWGConfig читает конфигурацию WireGuard в формате wg(8) — той же, которую
// применяет `wg setconf`. Читаем только нужные поля, остальные пропускаем.
// В файле лежит и закрытый ключ (PrivateKey) — прокси его не читает и не хранит.
func LoadWGConfig(path string) (*WGConfig, error) {
	sections, err := parseINI(path)
	if err != nil {
		return nil, err
	}
	var c WGConfig
	for _, s := range sections {
		var p WGPeer
		for _, it := range s.items {
			switch {
			case s.name == "interface" && it.key == "listenport":
				if c.ListenPort, err = strconv.Atoi(it.value); err != nil {
					return nil, fmt.Errorf("%s:%d: ListenPort — не число", path, it.line)
				}
			case s.name == "peer" && it.key == "publickey":
				p.PublicKey = it.value
			case s.name == "peer" && it.key == "presharedkey":
				if p.PresharedKey, err = parseKey(it.value); err != nil {
					return nil, fmt.Errorf("%s:%d: %w", path, it.line, err)
				}
			case s.name == "peer" && it.key == "endpoint":
				p.Endpoint = it.value
			case s.name == "peer" && it.key == "allowedips":
				p.AllowedIPs = it.value
			}
		}
		if s.name == "peer" {
			if p.PublicKey == "" {
				return nil, fmt.Errorf("%s: у пира нет PublicKey", path)
			}
			c.Peers = append(c.Peers, p)
		}
	}
	return &c, nil
}

// parseKey — ключ WireGuard: 32 байта в base64 (так их выдаёт wg genpsk).
func parseKey(s string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(key) != KeySize {
		return nil, fmt.Errorf("ключ должен быть %d байтами в base64 (как выдаёт wg genpsk)", KeySize)
	}
	return key, nil
}

// ClientPeer — пир, чей трафик идёт через клиента-прокси: его Endpoint
// указывает на адрес listen клиента-прокси (SPEC, раздел 3). Его PresharedKey
// и есть ключ абонента.
func (c *WGConfig) ClientPeer(listen netip.AddrPort) (*WGPeer, error) {
	for i := range c.Peers {
		p := &c.Peers[i]
		ep, err := netip.ParseAddrPort(p.Endpoint)
		if err != nil || ep != listen {
			continue
		}
		if p.PresharedKey == nil {
			return nil, fmt.Errorf("у пира %s нет PresharedKey — из него берётся ключ обёртки", shortKey(p.PublicKey))
		}
		return p, nil
	}
	return nil, fmt.Errorf("в конфигурации WireGuard нет пира с Endpoint = %s (адрес listen клиента-прокси)", listen)
}

// shortKey — начало открытого ключа для логов: «Ab3dE9fQ…».
func shortKey(k string) string {
	if len(k) > 8 {
		return k[:8] + "…"
	}
	return k
}
