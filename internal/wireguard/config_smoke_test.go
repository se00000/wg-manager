package wireguard

import (
	"strings"
	"testing"
)

func TestGenerateClientConfigTemplateWithEndpoint(t *testing.T) {
	t.Setenv("WG_ENDPOINT", "1.2.3.4")
	state := &ServerState{PublicKey: "SERVERPUB", ListenPort: 51820}
	peer := &PeerState{AllowedIPs: "10.0.0.2/32"}

	cfg := GenerateClientConfigTemplate(state, peer)

	for _, want := range []string{
		"PrivateKey = " + ClientPrivateKeyPlaceholder,
		"Address = 10.0.0.2/32",
		"DNS = 1.1.1.1",
		"PublicKey = SERVERPUB",
		"Endpoint = 1.2.3.4:51820",
		"PersistentKeepalive = 25",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("설정에 %q 가 없음:\n%s", want, cfg)
		}
	}
}

func TestGenerateClientConfigTemplateWithoutEndpoint(t *testing.T) {
	t.Setenv("WG_ENDPOINT", "")
	state := &ServerState{PublicKey: "SERVERPUB", ListenPort: 51820}
	peer := &PeerState{AllowedIPs: "10.0.0.2/32"}

	cfg := GenerateClientConfigTemplate(state, peer)
	if !strings.Contains(cfg, EndpointPlaceholder) {
		t.Errorf("WG_ENDPOINT 미설정 시 자리표시자가 있어야 함:\n%s", cfg)
	}
}

func TestResolveEndpointKeepsExplicitPort(t *testing.T) {
	t.Setenv("WG_ENDPOINT", "vpn.example.com:12345")
	if got := ResolveEndpoint(51820); got != "vpn.example.com:12345" {
		t.Errorf("포트가 이미 있으면 그대로 써야 함, got %q", got)
	}
}
