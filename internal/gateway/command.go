package gateway

import (
	"context"
	"io"
	"os/exec"
)

// CommandRunner는 게이트웨이가 운영체제 명령을 실행하는 경계입니다.
// 테스트에서는 실제 네트워크 명령 대신 가짜 실행기로 교체할 수 있습니다.
type CommandRunner interface {
	Run(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, error)
}

// ExecCommandRunner는 os/exec를 사용하는 기본 CommandRunner입니다.
type ExecCommandRunner struct{}

func (ExecCommandRunner) Run(
	ctx context.Context,
	stdin io.Reader,
	name string,
	args ...string,
) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = stdin
	return cmd.CombinedOutput()
}
