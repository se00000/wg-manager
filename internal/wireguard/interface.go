package wireguard

import (
	"fmt"
	"os/exec"
	"strings"
)

// detectExternalNIC은 기본 경로(default route)가 사용하는 NIC 이름을 반환합니다.
// 감지에 실패하면 빈 문자열을 반환합니다.
func detectExternalNIC() string {
	// 예: "default via 10.0.0.1 dev ens3 proto dhcp ..."
	out, err := exec.Command("ip", "-o", "-4", "route", "show", "to", "default").Output()
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(out))
	for i, f := range fields {
		if f == "dev" && i+1 < len(fields) {
			return fields[i+1]
		}
	}
	return ""
}

// EnableIPForward은 커널 IPv4 포워딩을 켭니다.
// iptables MASQUERADE 규칙만으로는 라우팅이 되지 않으므로 필수입니다.
func EnableIPForward() error {
	cmd := exec.Command("sudo", "sysctl", "-w", "net.ipv4.ip_forward=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("IP 포워딩 활성화 실패: %w\n출력: %s", err, output)
	}
	return nil
}

// InterfaceUp은 IP 포워딩을 켠 뒤 wg-quick up으로 인터페이스를 활성화합니다
func InterfaceUp(configPath string) error {
	if err := EnableIPForward(); err != nil {
		return err
	}
	cmd := exec.Command("sudo", "wg-quick", "up", configPath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("인터페이스 활성화 실패: %w\n출력: %s", err, output)
	}
	return nil
}

// InterfaceDown은 wg-quick down으로 인터페이스를 비활성화합니다
func InterfaceDown(configPath string) error {
	cmd := exec.Command("sudo", "wg-quick", "down", configPath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("인터페이스 비활성화 실패: %w\n출력: %s", err, output)
	}
	return nil
}
