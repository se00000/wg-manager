// Package detect는 WireGuard 피어의 이상행동을 메타데이터만으로 탐지합니다.
// 패킷 내용은 보지 않습니다.
package detect

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Sample은 한 시점에 수집한 피어 하나의 상태입니다.
type Sample struct {
	PublicKey string
	Endpoint  netip.Addr // 접속한 적이 없으면 IsValid()가 false
	Handshake time.Time  // 핸드셰이크한 적이 없으면 IsZero()가 true
	Received  uint64     // 서버가 받은 누적 바이트 (피어의 업로드)
	Sent      uint64     // 서버가 보낸 누적 바이트 (피어의 다운로드)
}

// ParseDump는 `wg show <인터페이스> dump` 출력을 해석합니다.
// 첫 줄의 서버 개인키와 각 줄의 PSK는 버리고, 에러에도 원문을 넣지 않습니다.
func ParseDump(dump string) ([]Sample, error) {
	lines := strings.Split(strings.TrimSpace(dump), "\n")
	if len(strings.Split(lines[0], "\t")) != 4 {
		return nil, fmt.Errorf("dump 1번째 줄 형식이 올바르지 않음")
	}

	samples := make([]Sample, 0, len(lines)-1)
	for i, line := range lines[1:] {
		sample, err := parsePeer(strings.Split(strings.TrimSpace(line), "\t"))
		if err != nil {
			return nil, fmt.Errorf("dump %d번째 줄: %w", i+2, err)
		}
		samples = append(samples, sample)
	}
	return samples, nil
}

// 필드 순서: 공개키, PSK, 엔드포인트, 허용 IP, 마지막 핸드셰이크, 수신, 송신, keepalive
func parsePeer(fields []string) (Sample, error) {
	if len(fields) != 8 {
		return Sample{}, fmt.Errorf("필드 수가 8이 아님 (%d)", len(fields))
	}
	sample := Sample{PublicKey: fields[0]}
	if fields[2] != "(none)" {
		endpoint, err := netip.ParseAddrPort(fields[2])
		if err != nil {
			return Sample{}, fmt.Errorf("엔드포인트가 올바르지 않음")
		}
		sample.Endpoint = endpoint.Addr().Unmap()
	}
	handshake, err := strconv.ParseInt(fields[4], 10, 64)
	if err != nil {
		return Sample{}, fmt.Errorf("핸드셰이크 시각이 올바르지 않음")
	}
	if handshake > 0 {
		sample.Handshake = time.Unix(handshake, 0).UTC()
	}
	if sample.Received, err = strconv.ParseUint(fields[5], 10, 64); err != nil {
		return Sample{}, fmt.Errorf("수신량이 올바르지 않음")
	}
	if sample.Sent, err = strconv.ParseUint(fields[6], 10, 64); err != nil {
		return Sample{}, fmt.Errorf("송신량이 올바르지 않음")
	}
	return sample, nil
}
