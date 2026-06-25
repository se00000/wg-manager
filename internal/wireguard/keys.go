package wireguard

import (
	"bytes"
	"fmt"
	"os/exec"
)

// KeyPair는 WireGuard 개인키/공개키 쌍을 담습니다
type KeyPair struct {
	PrivateKey string
	PublicKey  string
}

// GenerateKeyPair는 새로운 WireGuard 키 쌍을 생성합니다
func GenerateKeyPair() (*KeyPair, error) {
	privKey, err := exec.Command("wg", "genkey").Output()
	if err != nil {
		return nil, fmt.Errorf("개인키 생성 실패: %w", err)
	}

	pubKeyCmd := exec.Command("wg", "pubkey")
	pubKeyCmd.Stdin = bytes.NewReader(privKey)
	pubKey, err := pubKeyCmd.Output()
	if err != nil {
		return nil, fmt.Errorf("공개키 생성 실패: %w", err)
	}

	return &KeyPair{
		PrivateKey: string(bytes.TrimSpace(privKey)),
		PublicKey:  string(bytes.TrimSpace(pubKey)),
	}, nil
}
