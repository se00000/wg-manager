package detect

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"time"
)

// 탐지 규칙 이름
const (
	RuleTrafficSpike    = "traffic-spike"
	RuleEndpointFlap    = "endpoint-flap"
	RuleDormantPeer     = "dormant-peer"
	bytesPerMB          = 1_000_000
	defaultTrafficMB    = 500
	defaultPollInterval = 30 * time.Second
)

// Config는 탐지 임계값입니다.
type Config struct {
	Interval        time.Duration // 수집 주기
	TrafficWindow   time.Duration
	TrafficBytes    uint64 // TrafficWindow 동안 송수신 합계가 이 값을 넘으면 알림
	EndpointWindow  time.Duration
	EndpointChanges int           // EndpointWindow 동안 IP가 이 횟수 이상 바뀌면 알림
	DormantAfter    time.Duration // 이 기간 넘게 조용하다가 접속하면 알림
	Cooldown        time.Duration // 같은 피어와 규칙의 알림을 다시 내기까지의 시간
}

// DefaultConfig는 기본 임계값을 반환합니다.
func DefaultConfig() Config {
	return Config{
		Interval:        defaultPollInterval,
		TrafficWindow:   5 * time.Minute,
		TrafficBytes:    defaultTrafficMB * bytesPerMB,
		EndpointWindow:  10 * time.Minute,
		EndpointChanges: 3,
		DormantAfter:    7 * 24 * time.Hour,
		Cooldown:        30 * time.Minute,
	}
}

// ConfigFromEnv는 기본값에 환경변수 설정을 적용합니다.
func ConfigFromEnv() (Config, error) {
	config := DefaultConfig()
	if value := os.Getenv("WG_DETECT_INTERVAL"); value != "" {
		interval, err := time.ParseDuration(value)
		if err != nil || interval < time.Second || interval > time.Minute {
			return Config{}, fmt.Errorf("WG_DETECT_INTERVAL은 1s~1m 사이여야 함: %q", value)
		}
		config.Interval = interval
	}
	if value := os.Getenv("WG_DETECT_TRAFFIC_MB"); value != "" {
		megabytes, err := strconv.ParseUint(value, 10, 32)
		if err != nil || megabytes == 0 {
			return Config{}, fmt.Errorf("WG_DETECT_TRAFFIC_MB는 1 이상의 정수여야 함: %q", value)
		}
		config.TrafficBytes = megabytes * bytesPerMB
	}
	return config, nil
}

// Alert는 탐지 결과입니다.
type Alert struct {
	Time      time.Time `json:"time"`
	Rule      string    `json:"rule"`
	Peer      string    `json:"peer"`
	PublicKey string    `json:"public_key"`
	Detail    string    `json:"detail"`
}

type transfer struct {
	at    time.Time
	bytes uint64
}

type peerHistory struct {
	sampledAt time.Time
	received  uint64
	sent      uint64
	transfers []transfer
	endpoint  netip.Addr
	changes   []time.Time
	alertedAt map[string]time.Time
}

// Detector는 연속된 수집 결과를 비교해 이상행동을 판정합니다.
// 명령 실행이나 파일에 의존하지 않으며, 동시에 호출하면 안 됩니다.
type Detector struct {
	config Config
	peers  map[string]*peerHistory
	// handshakes는 재시작 후에도 휴면 여부를 알 수 있도록 파일에 저장되는 값입니다.
	handshakes map[string]time.Time
}

// NewDetector는 이전에 저장한 마지막 핸드셰이크 시각으로 Detector를 만듭니다.
func NewDetector(config Config, handshakes map[string]time.Time) *Detector {
	if handshakes == nil {
		handshakes = map[string]time.Time{}
	}
	return &Detector{config: config, peers: map[string]*peerHistory{}, handshakes: handshakes}
}

// Observe는 now에 수집한 전체 피어 상태를 반영하고 새 알림을 반환합니다.
func (d *Detector) Observe(now time.Time, samples []Sample) []Alert {
	var alerts []Alert
	present := make(map[string]bool, len(samples))
	for _, sample := range samples {
		present[sample.PublicKey] = true
		history := d.peers[sample.PublicKey]
		first := history == nil
		if first {
			history = &peerHistory{alertedAt: map[string]time.Time{}}
			d.peers[sample.PublicKey] = history
		}

		report := func(rule, detail string) {
			if last, ok := history.alertedAt[rule]; ok && now.Sub(last) < d.config.Cooldown {
				return
			}
			history.alertedAt[rule] = now
			alerts = append(alerts, Alert{Time: now, Rule: rule, PublicKey: sample.PublicKey, Detail: detail})
		}
		d.checkTraffic(now, sample, history, first, report)
		d.checkEndpoint(now, sample, history, report)
		d.checkDormant(sample, report)
	}

	// 삭제된 피어의 기록은 남기지 않습니다.
	for key := range d.peers {
		if !present[key] {
			delete(d.peers, key)
		}
	}
	for key := range d.handshakes {
		if !present[key] {
			delete(d.handshakes, key)
		}
	}
	return alerts
}

func (d *Detector) checkTraffic(now time.Time, sample Sample, history *peerHistory, first bool, report func(rule, detail string)) {
	reset := sample.Received < history.received || sample.Sent < history.sent
	// 수집이 오래 끊겼다면 그동안의 누적량을 최근 트래픽으로 볼 수 없습니다.
	stale := now.Sub(history.sampledAt) > d.config.TrafficWindow
	if !first && !reset && !stale {
		delta := (sample.Received - history.received) + (sample.Sent - history.sent)
		history.transfers = append(history.transfers, transfer{now, delta})
	}
	history.sampledAt, history.received, history.sent = now, sample.Received, sample.Sent

	var total uint64
	recent := history.transfers[:0]
	for _, t := range history.transfers {
		if now.Sub(t.at) < d.config.TrafficWindow {
			recent = append(recent, t)
			total += t.bytes
		}
	}
	history.transfers = recent
	if total > d.config.TrafficBytes {
		report(RuleTrafficSpike, fmt.Sprintf("최근 %s 동안 %.1fMB 송수신 (기준 %dMB)",
			formatWindow(d.config.TrafficWindow), float64(total)/bytesPerMB, d.config.TrafficBytes/bytesPerMB))
	}
}

// 같은 키를 두 기기가 쓰면 서버가 보는 접속 IP가 번갈아 바뀝니다.
// 포트는 NAT 때문에 정상적으로도 바뀌므로 IP만 비교합니다.
func (d *Detector) checkEndpoint(now time.Time, sample Sample, history *peerHistory, report func(rule, detail string)) {
	if sample.Endpoint.IsValid() {
		if history.endpoint.IsValid() && history.endpoint != sample.Endpoint {
			history.changes = append(history.changes, now)
		}
		history.endpoint = sample.Endpoint
	}

	recent := history.changes[:0]
	for _, at := range history.changes {
		if now.Sub(at) < d.config.EndpointWindow {
			recent = append(recent, at)
		}
	}
	history.changes = recent
	if len(recent) >= d.config.EndpointChanges {
		report(RuleEndpointFlap, fmt.Sprintf("최근 %s 동안 접속 IP가 %d번 바뀜 (현재 %s), 키 유출 의심",
			formatWindow(d.config.EndpointWindow), len(recent), history.endpoint))
	}
}

func (d *Detector) checkDormant(sample Sample, report func(rule, detail string)) {
	last, known := d.handshakes[sample.PublicKey]
	if !sample.Handshake.After(last) {
		return
	}
	d.handshakes[sample.PublicKey] = sample.Handshake
	if quiet := sample.Handshake.Sub(last); known && quiet > d.config.DormantAfter {
		report(RuleDormantPeer, fmt.Sprintf("%d일 만에 접속", int(quiet.Hours()/24)))
	}
}

func formatWindow(window time.Duration) string {
	return fmt.Sprintf("%g분", window.Minutes())
}
