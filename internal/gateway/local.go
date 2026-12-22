package gateway

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"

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

	up, err := b.isUp(ctx)
	if err != nil {
		return err
	}
	if !up {
		return nil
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

func (b *LocalBackend) isUp(ctx context.Context) (bool, error) {
	output, err := b.runner.Run(ctx, nil, "wg", "show", "interfaces")
	if err != nil {
		return false, fmt.Errorf("WireGuard 인터페이스 목록 조회 실패: %w\n출력: %s", err, output)
	}
	return slices.Contains(strings.Fields(string(output)), b.interfaceName), nil
}

func (b *LocalBackend) Dump(ctx context.Context) (string, error) {
	up, err := b.isUp(ctx)
	if err != nil {
		return "", err
	}
	if !up {
		return "", ErrInterfaceDown
	}
	output, err := b.runner.Run(ctx, nil, "wg", "show", b.interfaceName, "dump")
	if err != nil {
		// 출력에 개인키가 섞일 수 있으므로 에러에 포함하지 않습니다.
		return "", fmt.Errorf("WireGuard 상태 수집 실패: %w", err)
	}
	return string(output), nil
}
