package wireguard

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// 저장 경로
var storePath = filepath.Join(os.Getenv("HOME"), ".wg-manager")

// ServerState는 서버 키와 설정을 저장합니다
type ServerState struct {
	PrivateKey string       `json:"private_key"`
	PublicKey  string       `json:"public_key"`
	Address    string       `json:"address"`
	ListenPort int          `json:"listen_port"`
	Peers      []PeerState  `json:"peers"`
}

// PeerState는 피어 정보를 저장합니다
type PeerState struct {
	Name       string `json:"name"`
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
	AllowedIPs string `json:"allowed_ips"`
}

// LoadState는 저장된 상태를 불러옵니다
func LoadState() (*ServerState, error) {
	path := filepath.Join(storePath, "state.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("상태 파일 없음: %w", err)
	}

	var state ServerState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("상태 파일 파싱 실패: %w", err)
	}
	return &state, nil
}

// SaveState는 현재 상태를 파일로 저장합니다
func SaveState(state *ServerState) error {
	if err := os.MkdirAll(storePath, 0700); err != nil {
		return fmt.Errorf("디렉토리 생성 실패: %w", err)
	}

	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("JSON 변환 실패: %w", err)
	}

	path := filepath.Join(storePath, "state.json")
	return os.WriteFile(path, data, 0600)
}

