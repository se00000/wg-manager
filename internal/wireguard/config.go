package wireguard

import (
	"fmt"
	"os"
	"strings"
)

// InterfaceConfig는 WireGuard [Interface] 섹션을 나타냅니다
type InterfaceConfig struct {
	PrivateKey string
	Address    string
	ListenPort int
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

	for _, p := range peers {
		sb.WriteString("\n[Peer]\n")
		sb.WriteString(fmt.Sprintf("PublicKey = %s\n", p.PublicKey))
		sb.WriteString(fmt.Sprintf("AllowedIPs = %s\n", p.AllowedIPs))
	}

	return sb.String()
}
func SaveConfig(path string, config string) error {
	return os.WriteFile(path, []byte(config), 0600)
}
