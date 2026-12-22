package wireguard

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// ErrLiveApply는 실행 중인 인터페이스에 피어 변경을 반영하지 못했음을 나타냅니다.
var ErrLiveApply = errors.New("실행 중인 WireGuard 인터페이스에 반영 실패")

// PeerDevice는 실행 중인 WireGuard 인터페이스의 피어를 변경합니다.
// 인터페이스가 내려가 있으면 아무 작업도 하지 않고 nil을 반환해야 합니다.
type PeerDevice interface {
	SetPeer(publicKey, allowedIPs string) error
	RemovePeer(publicKey string) error
}

// Device는 AddPeer와 RemovePeer가 사용하는 장치입니다. 테스트에서 교체할 수 있습니다.
var Device PeerDevice = wgDevice{iface: WGInterface, run: runWG}

// wgDevice는 wg 명령으로 커널 인터페이스를 직접 변경합니다.
type wgDevice struct {
	iface string
	run   func(args ...string) (string, error)
}

func runWG(args ...string) (string, error) {
	output, err := exec.Command("sudo", append([]string{"wg"}, args...)...).Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return "", fmt.Errorf("wg %s: %w: %s", args[0], err, strings.TrimSpace(string(exitErr.Stderr)))
		}
		return "", fmt.Errorf("wg %s: %w", args[0], err)
	}
	return string(output), nil
}

func (d wgDevice) isUp() (bool, error) {
	output, err := d.run("show", "interfaces")
	if err != nil {
		return false, err
	}
	for _, name := range strings.Fields(output) {
		if name == d.iface {
			return true, nil
		}
	}
	return false, nil
}

func (d wgDevice) setIfUp(args ...string) error {
	up, err := d.isUp()
	if err != nil || !up {
		return err
	}
	_, err = d.run(append([]string{"set", d.iface}, args...)...)
	return err
}

func (d wgDevice) SetPeer(publicKey, allowedIPs string) error {
	return d.setIfUp("peer", publicKey, "allowed-ips", allowedIPs)
}

func (d wgDevice) RemovePeer(publicKey string) error {
	return d.setIfUp("peer", publicKey, "remove")
}

// AddPeer는 피어를 상태 파일에 등록하고 실행 중인 인터페이스에 즉시 반영합니다.
// 어느 한쪽이라도 실패하면 피어는 등록되지 않습니다.
func AddPeer(name, publicKey string) (*PeerState, error) {
	var peer *PeerState
	applied := false
	err := UpdateState(func(state *ServerState) error {
		var err error
		if peer, err = RegisterPeer(state, name, publicKey); err != nil {
			return err
		}
		if err := Device.SetPeer(peer.PublicKey, peer.AllowedIPs); err != nil {
			return fmt.Errorf("%w: %w", ErrLiveApply, err)
		}
		applied = true
		return nil
	})
	if err != nil {
		if applied {
			// 상태 저장에 실패했으므로 기록에 없는 피어가 접속하지 못하게 되돌립니다.
			if undoErr := Device.RemovePeer(peer.PublicKey); undoErr != nil {
				return nil, errors.Join(err, fmt.Errorf("%w: %w", ErrLiveApply, undoErr))
			}
		}
		return nil, err
	}
	return peer, nil
}

// RemovePeer는 피어의 접속을 즉시 차단한 뒤 상태 파일에서 제거합니다.
// 차단에 실패하면 상태 파일에 피어를 남겨, 삭제된 것처럼 보이는데 접속되는
// 상황을 막고 다시 시도할 수 있게 합니다.
func RemovePeer(name string) error {
	if err := ValidatePeerName(name); err != nil {
		return err
	}
	return UpdateState(func(state *ServerState) error {
		for i, peer := range state.Peers {
			if peer.Name != name {
				continue
			}
			if err := Device.RemovePeer(peer.PublicKey); err != nil {
				return fmt.Errorf("%w: %w", ErrLiveApply, err)
			}
			state.Peers = append(state.Peers[:i], state.Peers[i+1:]...)
			return nil
		}
		return ErrPeerNotFound
	})
}
