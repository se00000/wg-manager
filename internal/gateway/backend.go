package gateway

import (
	"context"
	"errors"
)

// ErrInterfaceDown은 인터페이스가 내려가 있어 조회할 수 없음을 나타냅니다.
var ErrInterfaceDown = errors.New("WireGuard 인터페이스가 내려가 있음")

// Backend는 제어 플레인이 네트워크 권한을 직접 가지지 않도록
// WireGuard 게이트웨이 동작의 경계를 정의합니다.
type Backend interface {
	Start(ctx context.Context, config string) error
	// Sync는 설정 파일을 저장하고, 인터페이스가 실행 중이면 즉시 반영합니다.
	Sync(ctx context.Context, config string) error
	Down(ctx context.Context) error
	Status(ctx context.Context) (string, error)
	// Dump는 `wg show dump` 원본을 반환합니다. 서버 개인키가 포함되므로
	// 로그에 남기지 않아야 합니다. 내려가 있으면 ErrInterfaceDown을 반환합니다.
	Dump(ctx context.Context) (string, error)
}
