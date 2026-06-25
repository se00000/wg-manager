package wireguard

import (
	"fmt"
	"os/exec"
)

// InterfaceUp은 wg-quick up으로 인터페이스를 활성화합니다
func InterfaceUp(configPath string) error {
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

func ShowStatus() {
	cmd := exec.Command("sudo", "wg", "show")
	output, err := cmd.CombinedOutput()
	if err != nil {
		fmt.Println("상태 조회 에러:", err)
		fmt.Println(string(output))
		return
	}
	fmt.Println(string(output))
}