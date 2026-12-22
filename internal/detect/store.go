package detect

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/se00000/wg-manager/internal/wireguard"
)

// maxAlerts를 넘으면 오래된 알림부터 버립니다.
const maxAlerts = 1000

type storedData struct {
	Handshakes map[string]time.Time `json:"last_handshakes"`
	Alerts     []Alert              `json:"alerts"`
}

func storePath() (string, error) {
	dir, err := wireguard.StateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "detect.json"), nil
}

func load() (*storedData, error) {
	stored := &storedData{Handshakes: map[string]time.Time{}, Alerts: []Alert{}}
	path, err := storePath()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return stored, nil
	}
	if err != nil {
		return nil, fmt.Errorf("탐지 기록 읽기 실패: %w", err)
	}
	if err := json.Unmarshal(data, stored); err != nil {
		return nil, fmt.Errorf("탐지 기록 파싱 실패: %w", err)
	}
	return stored, nil
}

// save는 CLI가 동시에 읽어도 쓰다 만 파일을 보지 않도록 임시 파일을 교체합니다.
func (s *storedData) save() error {
	if len(s.Alerts) > maxAlerts {
		s.Alerts = s.Alerts[len(s.Alerts)-maxAlerts:]
	}
	path, err := storePath()
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("탐지 기록 변환 실패: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("탐지 기록 디렉토리 생성 실패: %w", err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), "detect-*.tmp") // 권한 0600
	if err != nil {
		return fmt.Errorf("탐지 기록 저장 실패: %w", err)
	}
	defer os.Remove(temporary.Name())
	_, writeErr := temporary.Write(data)
	if err := errors.Join(writeErr, temporary.Close()); err != nil {
		return fmt.Errorf("탐지 기록 저장 실패: %w", err)
	}
	if err := os.Rename(temporary.Name(), path); err != nil {
		return fmt.Errorf("탐지 기록 저장 실패: %w", err)
	}
	return nil
}

// LoadAlerts는 저장된 알림을 최신순으로 반환합니다.
func LoadAlerts() ([]Alert, error) {
	stored, err := load()
	if err != nil {
		return nil, err
	}
	newest := make([]Alert, 0, len(stored.Alerts))
	for i := len(stored.Alerts) - 1; i >= 0; i-- {
		newest = append(newest, stored.Alerts[i])
	}
	return newest, nil
}
