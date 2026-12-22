package gateway

import (
	"context"
	"errors"
	"fmt"

	"github.com/se00000/wg-manager/internal/wireguard"
)

// ErrApply는 피어 변경을 WireGuard에 반영하지 못했음을 나타냅니다.
var ErrApply = errors.New("WireGuard에 피어 변경 반영 실패")

// AddPeer는 피어를 등록하고 설정 파일과 실행 중인 인터페이스에 즉시 반영합니다.
// 어느 한쪽이라도 실패하면 이전 설정으로 되돌립니다.
func AddPeer(ctx context.Context, backend Backend, name, publicKey string) (*wireguard.PeerState, error) {
	var peer *wireguard.PeerState
	var previous string
	attempted := false
	err := wireguard.UpdateState(func(state *wireguard.ServerState) error {
		previous = wireguard.ServerConfig(state)
		var err error
		if peer, err = wireguard.RegisterPeer(state, name, publicKey); err != nil {
			return err
		}
		attempted = true
		if err := backend.Sync(ctx, wireguard.ServerConfig(state)); err != nil {
			return fmt.Errorf("%w: %w", ErrApply, err)
		}
		return nil
	})
	if err == nil {
		return peer, nil
	}
	if attempted {
		// 상태 파일에 없는 피어가 접속하지 못하게 합니다. 요청이 취소됐어도 실행합니다.
		if undoErr := backend.Sync(context.WithoutCancel(ctx), previous); undoErr != nil {
			err = errors.Join(err, fmt.Errorf("%w: 되돌리기 실패: %w", ErrApply, undoErr))
		}
	}
	return nil, err
}

// RemovePeer는 피어의 접속을 즉시 차단한 뒤 상태 파일에서 제거합니다.
// 차단에 실패하면 상태 파일에 피어를 남겨, 삭제된 것처럼 보이는데 접속되는
// 상황을 막고 다시 시도할 수 있게 합니다.
func RemovePeer(ctx context.Context, backend Backend, name string) error {
	if err := wireguard.ValidatePeerName(name); err != nil {
		return err
	}
	return wireguard.UpdateState(func(state *wireguard.ServerState) error {
		for i, peer := range state.Peers {
			if peer.Name != name {
				continue
			}
			state.Peers = append(state.Peers[:i], state.Peers[i+1:]...)
			if err := backend.Sync(ctx, wireguard.ServerConfig(state)); err != nil {
				return fmt.Errorf("%w: %w", ErrApply, err)
			}
			return nil
		}
		return wireguard.ErrPeerNotFound
	})
}
