package wireguard

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

var (
	ErrPeerExists      = errors.New("이미 존재하는 피어")
	ErrPublicKeyExists = errors.New("이미 등록된 공개키")
	ErrPeerNotFound    = errors.New("피어 없음")
	ErrNoAvailableIP   = errors.New("할당 가능한 피어 IP가 없음")
	peerNamePattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// ValidatePeerName은 이름이 URL과 HTTP 헤더에서 안전하게 사용 가능한지 확인합니다.
func ValidatePeerName(name string) error {
	if !peerNamePattern.MatchString(name) {
		return errors.New("이름은 영문자 또는 숫자로 시작하는 1~64자의 영문자, 숫자, 점, 밑줄, 하이픈만 허용")
	}
	return nil
}

// NormalizePublicKey는 WireGuard 공개키의 base64 형식과 길이를 검증합니다.
func NormalizePublicKey(publicKey string) (string, error) {
	publicKey = strings.TrimSpace(publicKey)
	decoded, err := base64.StdEncoding.DecodeString(publicKey)
	if err != nil || len(decoded) != 32 {
		return "", errors.New("WireGuard 공개키는 base64로 인코딩된 32바이트 값이어야 함")
	}
	if base64.StdEncoding.EncodeToString(decoded) != publicKey {
		return "", errors.New("WireGuard 공개키가 정규 base64 형식이 아님")
	}
	allZero := true
	for _, value := range decoded {
		if value != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return "", errors.New("WireGuard 공개키는 0으로만 구성될 수 없음")
	}
	return publicKey, nil
}

// AllocatePeerIP는 서버 서브넷에서 실제로 사용되지 않는 첫 호스트 주소를 찾습니다.
func AllocatePeerIP(state *ServerState) (string, error) {
	prefix, err := netip.ParsePrefix(state.Address)
	if err != nil || !prefix.Addr().Is4() {
		return "", fmt.Errorf("서버 IPv4 주소가 올바르지 않음: %q", state.Address)
	}
	prefix = prefix.Masked()
	used := map[netip.Addr]bool{stateAddress(state.Address): true}
	for _, peer := range state.Peers {
		peerPrefix, err := netip.ParsePrefix(peer.AllowedIPs)
		if err == nil && peerPrefix.Addr().Is4() {
			used[peerPrefix.Addr()] = true
		}
	}

	// 네트워크 주소와 브로드캐스트 주소는 할당하지 않습니다.
	for candidate := prefix.Addr().Next(); prefix.Contains(candidate); candidate = candidate.Next() {
		if !prefix.Contains(candidate.Next()) {
			break
		}
		if !used[candidate] {
			return candidate.String() + "/32", nil
		}
	}
	return "", ErrNoAvailableIP
}

func stateAddress(address string) netip.Addr {
	prefix, err := netip.ParsePrefix(address)
	if err != nil {
		return netip.Addr{}
	}
	return prefix.Addr()
}

// RegisterPeer는 검증된 공개키만 저장하고 사용 가능한 IP를 할당합니다.
func RegisterPeer(state *ServerState, name, publicKey string) (*PeerState, error) {
	if err := ValidatePeerName(name); err != nil {
		return nil, err
	}
	normalizedKey, err := NormalizePublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	for _, peer := range state.Peers {
		if peer.Name == name {
			return nil, ErrPeerExists
		}
		if peer.PublicKey == normalizedKey {
			return nil, ErrPublicKeyExists
		}
	}

	allowedIPs, err := AllocatePeerIP(state)
	if err != nil {
		return nil, err
	}
	peer := PeerState{Name: name, PublicKey: normalizedKey, AllowedIPs: allowedIPs}
	state.Peers = append(state.Peers, peer)
	return &peer, nil
}
