package wireguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

const stateDirEnv = "WG_STATE_DIR"

var stateMu sync.Mutex

var ErrLegacyClientPrivateKeys = errors.New("기존 상태 파일에 클라이언트 개인키가 남아 있음")

// ServerState는 서버 키와 설정을 저장합니다
type ServerState struct {
	PrivateKey string      `json:"private_key"`
	PublicKey  string      `json:"public_key"`
	Address    string      `json:"address"`
	ListenPort int         `json:"listen_port"`
	Peers      []PeerState `json:"peers"`
}

// PeerState는 피어 정보를 저장합니다
type PeerState struct {
	Name       string `json:"name"`
	PublicKey  string `json:"public_key"`
	AllowedIPs string `json:"allowed_ips"`
}

// persistedPeerState는 예전 state.json의 private_key를 감지하기 위한 형식입니다.
// 개인키는 PeerState로 옮기지 않으며, 파일을 불러온 직후 제거됩니다.
type persistedPeerState struct {
	Name       string `json:"name"`
	PrivateKey string `json:"private_key,omitempty"`
	PublicKey  string `json:"public_key"`
	AllowedIPs string `json:"allowed_ips"`
}

type persistedServerState struct {
	PrivateKey string               `json:"private_key"`
	PublicKey  string               `json:"public_key"`
	Address    string               `json:"address"`
	ListenPort int                  `json:"listen_port"`
	Peers      []persistedPeerState `json:"peers"`
}

// StateDir는 상태 파일을 저장하는 디렉토리를 반환합니다.
func StateDir() (string, error) {
	if dir := os.Getenv(stateDirEnv); dir != "" {
		return dir, nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("사용자 홈 디렉토리 확인 실패: %w", err)
	}
	return filepath.Join(home, ".wg-manager"), nil
}

func stateFilePath() (string, error) {
	dir, err := StateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "state.json"), nil
}

// LoadState는 저장된 상태를 불러옵니다
func LoadState() (*ServerState, error) {
	stateMu.Lock()
	defer stateMu.Unlock()

	state, migrated, err := loadStateUnlocked()
	if err != nil {
		return nil, err
	}
	if migrated {
		return nil, fmt.Errorf("%w: 클라이언트에 개인키 사본이 있는지 확인한 뒤 migrate-state 명령을 실행하세요", ErrLegacyClientPrivateKeys)
	}
	return state, nil
}

func loadStateUnlocked() (*ServerState, bool, error) {
	path, err := stateFilePath()
	if err != nil {
		return nil, false, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, fmt.Errorf("상태 파일 읽기 실패: %w", err)
	}

	var persisted persistedServerState
	if err := json.Unmarshal(data, &persisted); err != nil {
		return nil, false, fmt.Errorf("상태 파일 파싱 실패: %w", err)
	}

	state := &ServerState{
		PrivateKey: persisted.PrivateKey,
		PublicKey:  persisted.PublicKey,
		Address:    persisted.Address,
		ListenPort: persisted.ListenPort,
		Peers:      make([]PeerState, len(persisted.Peers)),
	}
	migrated := false
	for i, peer := range persisted.Peers {
		state.Peers[i] = PeerState{
			Name:       peer.Name,
			PublicKey:  peer.PublicKey,
			AllowedIPs: peer.AllowedIPs,
		}
		if peer.PrivateKey != "" {
			migrated = true
		}
	}
	return state, migrated, nil
}

// SaveState는 현재 상태를 파일로 저장합니다
func SaveState(state *ServerState) error {
	stateMu.Lock()
	defer stateMu.Unlock()
	return saveStateUnlocked(state)
}

func saveStateUnlocked(state *ServerState) error {
	path, err := stateFilePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("디렉토리 생성 실패: %w", err)
	}
	if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("상태 디렉토리 권한 설정 실패: %w", err)
	}

	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("JSON 변환 실패: %w", err)
	}

	if err := os.WriteFile(path, data, 0600); err != nil {
		return err
	}
	return os.Chmod(path, 0600)
}

// UpdateState는 상태 파일의 읽기-수정-쓰기를 하나의 임계 구역에서 수행합니다.
func UpdateState(update func(*ServerState) error) error {
	stateMu.Lock()
	defer stateMu.Unlock()

	state, migrated, err := loadStateUnlocked()
	if err != nil {
		return err
	}
	if migrated {
		return fmt.Errorf("%w: 먼저 migrate-state 명령을 실행하세요", ErrLegacyClientPrivateKeys)
	}
	if err := update(state); err != nil {
		return err
	}
	return saveStateUnlocked(state)
}

// DropLegacyClientPrivateKeys는 명시적인 운영자 요청으로 기존 클라이언트
// 개인키를 상태 파일에서 제거합니다. 클라이언트 사본을 확인한 뒤 호출해야 합니다.
func DropLegacyClientPrivateKeys() (int, error) {
	stateMu.Lock()
	defer stateMu.Unlock()

	state, migrated, err := loadStateUnlocked()
	if err != nil {
		return 0, err
	}
	if !migrated {
		return 0, nil
	}

	path, err := stateFilePath()
	if err != nil {
		return 0, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var persisted persistedServerState
	if err := json.Unmarshal(data, &persisted); err != nil {
		return 0, err
	}
	removed := 0
	for _, peer := range persisted.Peers {
		if peer.PrivateKey != "" {
			removed++
		}
	}
	if err := saveStateUnlocked(state); err != nil {
		return 0, err
	}
	return removed, nil
}
