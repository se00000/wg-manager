package detect

import (
	"context"
	"errors"
	"log"
	"maps"
	"time"

	"github.com/se00000/wg-manager/internal/gateway"
	"github.com/se00000/wg-manager/internal/wireguard"
)

// Monitor는 주기적으로 수집, 판정, 저장을 수행합니다.
type Monitor struct {
	config   Config
	dump     func(context.Context) (string, error)
	detector *Detector
	stored   *storedData
	unsaved  bool
}

// NewMonitor는 저장된 탐지 기록을 이어받는 Monitor를 만듭니다.
func NewMonitor(config Config, dump func(context.Context) (string, error)) (*Monitor, error) {
	stored, err := load()
	if err != nil {
		return nil, err
	}
	return &Monitor{
		config:   config,
		dump:     dump,
		detector: NewDetector(config, maps.Clone(stored.Handshakes)),
		stored:   stored,
	}, nil
}

// Run은 ctx가 끝날 때까지 수집을 반복합니다. 같은 에러는 한 번만 기록합니다.
func (m *Monitor) Run(ctx context.Context) {
	ticker := time.NewTicker(m.config.Interval)
	defer ticker.Stop()
	lastError := ""
	for {
		message := ""
		if err := m.poll(ctx, time.Now().UTC()); err != nil {
			message = err.Error()
		}
		if message != "" && message != lastError {
			log.Println("이상행동 탐지 에러:", message)
		}
		lastError = message

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (m *Monitor) poll(ctx context.Context, now time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, m.config.Interval)
	defer cancel()
	dump, err := m.dump(ctx)
	if errors.Is(err, gateway.ErrInterfaceDown) {
		return nil
	}
	if err != nil {
		return err
	}
	samples, err := ParseDump(dump)
	if err != nil {
		return err
	}

	alerts := m.detector.Observe(now, samples)
	if len(alerts) > 0 {
		names := map[string]string{}
		state, stateErr := wireguard.LoadState()
		if stateErr == nil {
			for _, peer := range state.Peers {
				names[peer.PublicKey] = peer.Name
			}
		}
		for i := range alerts {
			alerts[i].Peer = names[alerts[i].PublicKey]
			if alerts[i].Peer == "" {
				alerts[i].Peer = "(알 수 없음)"
			}
			log.Printf("⚠️  [%s] %s: %s", alerts[i].Rule, alerts[i].Peer, alerts[i].Detail)
		}
		m.stored.Alerts = append(m.stored.Alerts, alerts...)
		m.unsaved = true
	}
	if !maps.Equal(m.stored.Handshakes, m.detector.handshakes) {
		m.stored.Handshakes = maps.Clone(m.detector.handshakes)
		m.unsaved = true
	}
	if !m.unsaved {
		return nil
	}
	if err := m.stored.save(); err != nil {
		return err // 다음 주기에 다시 저장합니다.
	}
	m.unsaved = false
	return nil
}
