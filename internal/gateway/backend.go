package gateway

import "context"

// Backend는 제어 플레인이 네트워크 권한을 직접 가지지 않도록
// WireGuard 게이트웨이 동작의 경계를 정의합니다.
type Backend interface {
	Start(ctx context.Context, config string) error
	Sync(ctx context.Context, config string) error
	Down(ctx context.Context) error
	Status(ctx context.Context) (string, error)
}
