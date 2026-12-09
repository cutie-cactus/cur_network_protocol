// config_test.go — чтение конфига obfs-proxy и конфигурации WireGuard.
package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, dir, name, text string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestProxyConfigClient(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, dir, "client.conf", `
# комментарий
mode = client
listen = 127.0.0.1:7000      # сюда смотрит WireGuard
server = 10.0.0.2:40000
bind = :40001
wireguard-config = wg0.conf  # относительно каталога конфига
rule0 = const fixed reverse
change-interval = 30s
`)
	c, err := LoadProxyConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != "client" || c.Listen != "127.0.0.1:7000" || c.Bind != ":40001" ||
		c.WireGuardConfig != filepath.Join(dir, "wg0.conf") ||
		c.Rule0 != (Rule{HeaderConst, JunkFixed, true}) || c.ChangeInterval != 30*time.Second {
		t.Fatalf("%+v", c)
	}
}

func TestProxyConfigDefaultsAndErrors(t *testing.T) {
	dir := t.TempDir()
	c, err := LoadProxyConfig(writeFile(t, dir, "s.conf", "mode = server\nlisten = :40000\nwireguard-config = /x/wg1.conf\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Rule0 != (Rule{HeaderRange, JunkRandom, false}) || c.SessionTimeout != 180*time.Second || c.Allow.String() != "const range mask fixed random align reverse" {
		t.Fatalf("умолчания: %+v", c)
	}
	bad := map[string]string{
		"без режима":                 "listen = :1\nwireguard-config = x\n",
		"неизвестный параметр":       "mode = server\nlisten = :1\nwireguard-config = x\nfoo = 1\n",
		"без wireguard-config":       "mode = server\nlisten = :1\n",
		"клиент без server":          "mode = client\nlisten = 127.0.0.1:1\nwireguard-config = x\n",
		"правило 0 не из allow":      "mode = server\nlisten = :1\nwireguard-config = x\nrule0 = mask align\nallow = const fixed\n",
		"тайм-аут меньше клиента":    "mode = server\nlisten = :1\nwireguard-config = x\nsession-timeout = 60s\n",
		"слишком частая смена":       "mode = client\nlisten = 127.0.0.1:1\nserver = 1.2.3.4:5\nwireguard-config = x\nchange-interval = 100ms\n",
		"строка без знака равенства": "mode server\n",
	}
	for name, text := range bad {
		if _, err := LoadProxyConfig(writeFile(t, dir, "bad.conf", text)); err == nil {
			t.Errorf("%s: конфиг принят", name)
		}
	}
}

func TestWGConfig(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, dir, "wg0.conf", `
[Interface]
PrivateKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
ListenPort = 51821

[Peer]
PublicKey = AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
AllowedIPs = 10.100.0.9/32

[Peer]
publickey = BQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
PresharedKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
Endpoint = 127.0.0.1:7000
AllowedIPs = 10.100.0.2/32
`)
	c, err := LoadWGConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.ListenPort != 51821 || len(c.Peers) != 2 || c.Peers[0].PresharedKey != nil || len(c.Peers[1].PresharedKey) != 32 {
		t.Fatalf("%+v", c)
	}
	// Клиент берёт пира, чей Endpoint — адрес listen клиента-прокси.
	peer, err := c.ClientPeer(netip.MustParseAddrPort("127.0.0.1:7000"))
	if err != nil || !strings.HasPrefix(peer.PublicKey, "BQEC") {
		t.Fatalf("%v %v", peer, err)
	}
	if _, err := c.ClientPeer(netip.MustParseAddrPort("127.0.0.1:7001")); err == nil {
		t.Fatal("нашёлся пир с чужим Endpoint")
	}
	if _, err := LoadWGConfig(writeFile(t, dir, "bad.conf", "[Peer]\nPublicKey = x\nPresharedKey = short\n")); err == nil {
		t.Fatal("короткий PresharedKey принят")
	}
}

// Предел MTU из SPEC, раздел 9.
func TestMaxTunnelMTU(t *testing.T) {
	if got := maxTunnelMTU(ethernetMTU, ipv4HeaderLen); got != 1327 {
		t.Fatalf("IPv4: %d, в SPEC 1327", got)
	}
	if got := maxTunnelMTU(ethernetMTU, ipv6HeaderLen); got != 1307 {
		t.Fatalf("IPv6: %d, в SPEC 1307", got)
	}
}
