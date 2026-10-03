package gateway

import (
	"bytes"
	"context"
	"fmt"

	"github.com/se00000/wg-manager/internal/wireguard"
)

type LocalBackend struct {
	configPath    string
	interfaceName string
	runner        CommandRunner
}

var _ Backend = (*LocalBackend)(nil)

func NewLocalBackend(
	configPath string,
	interfaceName string,
	runner CommandRunner,
) *LocalBackend {
	return &LocalBackend{
		configPath:    configPath,
		interfaceName: interfaceName,
		runner:        runner,
	}
}

func (b *LocalBackend) Sync(ctx context.Context, config string) error {
	if err := wireguard.SaveConfig(b.configPath, config); err != nil {
		return fmt.Errorf("WireGuard 설정 저장 실패: %w", err)
	}

	stripped, err := b.runner.Run(
		ctx,
		nil,
		"wg-quick",
		"strip",
		b.configPath,
	)
	if err != nil {
		return fmt.Errorf("WireGuard 설정 변환 실패: %w\n출력: %s", err, stripped)
	}

	output, err := b.runner.Run(
		ctx,
		bytes.NewReader(stripped),
		"wg",
		"syncconf",
		b.interfaceName,
		"/dev/stdin",
	)
	if err != nil {
		return fmt.Errorf("WireGuard 설정 반영 실패: %w\n출력: %s", err, output)
	}

	return nil
}
func (b *LocalBackend) Start(ctx context.Context, config string) error {
	if err := wireguard.SaveConfig(b.configPath, config); err != nil {
		return fmt.Errorf("WireGuard 설정 저장 실패: %w", err)
	}

	output, err := b.runner.Run(
		ctx,
		nil,
		"sysctl",
		"-w",
		"net.ipv4.ip_forward=1",
	)
	if err != nil {
		return fmt.Errorf("IP 포워딩 활성화 실패: %w\n출력: %s", err, output)
	}
	output, err = b.runner.Run(
		ctx,
		nil,
		"wg-quick",
		"up",
		b.configPath,
	)
	if err != nil {
		return fmt.Errorf("WireGuard 인터페이스 시작 실패: %w\n출력: %s", err, output)
	}
	return nil
}

func (b *LocalBackend) Down(ctx context.Context) error {
	output, err := b.runner.Run(
		ctx,
		nil,
		"wg-quick",
		"down",
		b.configPath,
	)
	if err != nil {
		return fmt.Errorf("WireGuard 인터페이스 다운 실패: %w\n출력: %s", err, output)
	}
	return nil
}

func (b *LocalBackend) Status(ctx context.Context) (string, error) {
	output, err := b.runner.Run(
		ctx,
		nil,
		"wg",
		"show",
		b.interfaceName,
	)

	if err != nil {
		return "", fmt.Errorf("WireGuard 인터페이스 상태 오류: %w\n출력: %s", err, output)
	}
	return string(output), nil
}
