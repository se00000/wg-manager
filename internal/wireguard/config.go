package wireguard

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// WireGuard 인터페이스 이름과 외부 NIC 이름의 기본값 (환경변수로 덮어쓸 수 있음)
const (
	defaultWGInterface = "wg0"
	defaultExternalNIC = "eth0"
)

// envOr는 환경변수 key의 값을 반환하고, 비어 있으면 fallback을 반환합니다
func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// WGInterface는 환경변수 WG_INTERFACE로 설정하며, 없으면 기본값(wg0)을 씁니다.
var WGInterface = envOr("WG_INTERFACE", defaultWGInterface)

// ConfigPath는 wg-quick 설정 파일 경로입니다. wg-quick은 파일 이름을 인터페이스
// 이름으로 사용하므로 반드시 WGInterface와 같은 이름이어야 합니다.
// 개인키가 담기므로 /tmp가 아닌 root 전용 /etc/wireguard에 저장합니다 (sudo 필요).
var ConfigPath = "/etc/wireguard/" + WGInterface + ".conf"

// ExternalNIC은 다음 우선순위로 결정됩니다:
//  1. 환경변수 WG_EXTERNAL_NIC
//  2. 기본 경로(default route)에서 자동 감지 (OCI의 ens3 등)
//  3. 기본값 eth0
var ExternalNIC = resolveExternalNIC()

func resolveExternalNIC() string {
	if v := os.Getenv("WG_EXTERNAL_NIC"); v != "" {
		return v
	}
	if nic := detectExternalNIC(); nic != "" {
		return nic
	}
	return defaultExternalNIC
}

// DefaultPostUp / DefaultPostDown은 NAT 및 포워딩을 위한 기본 iptables 규칙입니다
var (
	DefaultPostUp = fmt.Sprintf(
		"iptables -A FORWARD -i %s -j ACCEPT; iptables -t nat -A POSTROUTING -o %s -j MASQUERADE",
		WGInterface, ExternalNIC,
	)
	DefaultPostDown = fmt.Sprintf(
		"iptables -D FORWARD -i %s -j ACCEPT; iptables -t nat -D POSTROUTING -o %s -j MASQUERADE",
		WGInterface, ExternalNIC,
	)
)

// InterfaceConfig는 WireGuard [Interface] 섹션을 나타냅니다
type InterfaceConfig struct {
	PrivateKey string
	Address    string
	ListenPort int
	PostUp     string
	PostDown   string
}

// PeerConfig는 WireGuard [Peer] 섹션을 나타냅니다
type PeerConfig struct {
	PublicKey  string
	AllowedIPs string
}

// GenerateConfig는 Interface와 Peer 정보를 받아 .conf 형식 문자열을 만듭니다
func GenerateConfig(iface InterfaceConfig, peers []PeerConfig) string {
	var sb strings.Builder

	sb.WriteString("[Interface]\n")
	sb.WriteString(fmt.Sprintf("PrivateKey = %s\n", iface.PrivateKey))
	sb.WriteString(fmt.Sprintf("Address = %s\n", iface.Address))
	sb.WriteString(fmt.Sprintf("ListenPort = %d\n", iface.ListenPort))

	if iface.PostUp != "" {
		sb.WriteString(fmt.Sprintf("PostUp = %s\n", iface.PostUp))
	}
	if iface.PostDown != "" {
		sb.WriteString(fmt.Sprintf("PostDown = %s\n", iface.PostDown))
	}

	for _, p := range peers {
		sb.WriteString("\n[Peer]\n")
		sb.WriteString(fmt.Sprintf("PublicKey = %s\n", p.PublicKey))
		sb.WriteString(fmt.Sprintf("AllowedIPs = %s\n", p.AllowedIPs))
	}

	return sb.String()
}

func SaveConfig(path string, config string) error {
	// /etc/wireguard 등 저장 디렉토리가 없으면 root 전용 권한으로 생성
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("설정 디렉토리 생성 실패: %w", err)
	}
	if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("설정 디렉토리 권한 설정 실패: %w", err)
	}
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		return err
	}
	return os.Chmod(path, 0600)
}

// EndpointPlaceholder는 WG_ENDPOINT 미설정 시 클라이언트 설정에 들어가는 자리표시자입니다
const EndpointPlaceholder = "<서버IP>"

// ResolveEndpoint는 클라이언트 설정의 Endpoint(서버 공인 주소)를 결정합니다.
// 환경변수 WG_ENDPOINT(예: "1.2.3.4" 또는 "vpn.example.com")를 사용하며,
// 포트가 없으면 서버 ListenPort를 붙입니다. 미설정이면 자리표시자를 반환합니다.
func ResolveEndpoint(listenPort int) string {
	host := os.Getenv("WG_ENDPOINT")
	if host == "" {
		return fmt.Sprintf("%s:%d", EndpointPlaceholder, listenPort)
	}
	if strings.Contains(host, ":") {
		return host
	}
	return fmt.Sprintf("%s:%d", host, listenPort)
}

// ClientPrivateKeyPlaceholder는 서버가 알 수 없는 클라이언트 개인키 자리표시자입니다.
const ClientPrivateKeyPlaceholder = "<클라이언트에서 생성한 개인키>"

// GenerateClientConfigTemplate은 개인키가 없는 클라이언트용 .conf 템플릿을 만듭니다.
// 개인키는 클라이언트 기기에서만 생성하고 자리표시자를 로컬에서 교체해야 합니다.
func GenerateClientConfigTemplate(state *ServerState, peer *PeerState) string {
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s
DNS = %s

[Peer]
PublicKey = %s
Endpoint = %s
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
`,
		ClientPrivateKeyPlaceholder,
		peer.AllowedIPs,
		envOr("WG_DNS", "1.1.1.1"),
		state.PublicKey,
		ResolveEndpoint(state.ListenPort),
	)
}

// ServerConfig는 저장된 상태 전체를 서버용 .conf 문자열로 만듭니다.
func ServerConfig(state *ServerState) string {
	peers := make([]PeerConfig, len(state.Peers))
	for i, p := range state.Peers {
		peers[i] = PeerConfig{PublicKey: p.PublicKey, AllowedIPs: p.AllowedIPs}
	}
	return GenerateConfig(InterfaceConfig{
		PrivateKey: state.PrivateKey,
		Address:    state.Address,
		ListenPort: state.ListenPort,
		PostUp:     DefaultPostUp,
		PostDown:   DefaultPostDown,
	}, peers)
}
