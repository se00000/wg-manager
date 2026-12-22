package gateway

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type syncTestRunner struct {
	calls      []string
	inputs     []string
	interfaces string
}

func (r *syncTestRunner) Run(
	ctx context.Context,
	stdin io.Reader,
	name string,
	args ...string,
) ([]byte, error) {
	var input string
	if stdin != nil {
		data, _ := io.ReadAll(stdin)
		input = string(data)
	}

	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	r.inputs = append(r.inputs, input)

	if name == "wg" && len(args) > 1 && args[1] == "interfaces" {
		return []byte(r.interfaces), nil
	}

	if name == "wg" && len(args) > 0 && args[0] == "show" {
		return []byte("interface: wg0"), nil
	}

	if name == "wg-quick" {
		return []byte("stripped configuration"), nil
	}

	return nil, nil
}

func TestLocalBackendSync(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "wg0.conf")
	runner := &syncTestRunner{interfaces: "wg1 wg0\n"}

	backend := NewLocalBackend(configPath, "wg0", runner)
	err := backend.Sync(context.Background(), "full configuration")
	if err != nil {
		t.Fatal(err)
	}

	if data, err := os.ReadFile(configPath); err != nil {
		t.Fatal(err)
	} else if string(data) != "full configuration" {
		t.Fatalf("저장된 설정 = %q", data)
	}

	if len(runner.calls) != 3 {
		t.Fatalf("명령 실행 횟수 = %d, 예상값 = 3", len(runner.calls))
	}

	if runner.calls[1] != "wg-quick strip "+configPath {
		t.Fatalf("두 번째 명령 = %q", runner.calls[1])
	}

	if runner.calls[2] != "wg syncconf wg0 /dev/stdin" {
		t.Fatalf("세 번째 명령 = %q", runner.calls[2])
	}

	if runner.inputs[2] != "stripped configuration" {
		t.Fatalf("syncconf 입력 = %q", runner.inputs[2])
	}
}
func TestLocalBackendStart(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "wg0.conf")
	runner := &syncTestRunner{}

	backend := NewLocalBackend(configPath, "wg0", runner)
	err := backend.Start(context.Background(), "server configuration")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}

	if string(data) != "server configuration" {
		t.Fatalf("저장된 설정 = %q", data)
	}
	if len(runner.calls) < 1 {
		t.Fatal("sysctl 명령이 실행되지 않음")
	}

	if runner.calls[0] != "sysctl -w net.ipv4.ip_forward=1" {
		t.Fatalf("첫 번째 명령 = %q", runner.calls[0])
	}

	if len(runner.calls) < 2 {
		t.Fatal("wg-quick up 명령이 실행되지 않음")
	}

	if runner.calls[1] != "wg-quick up "+configPath {
		t.Fatalf("두 번째 명령 = %q", runner.calls[1])
	}
}

func TestLocalBackendDown(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "wg0.conf")
	runner := &syncTestRunner{}

	backend := NewLocalBackend(configPath, "wg0", runner)
	err := backend.Down(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if len(runner.calls) != 1 {
		t.Fatalf("명령 실행 횟수 = %d, 예상값 = 1", len(runner.calls))
	}

	if runner.calls[0] != "wg-quick down "+configPath {
		t.Fatalf("첫 번째 명령 = %q", runner.calls[0])
	}
}

func TestLocalBackendStatus(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "wg0.conf")
	runner := &syncTestRunner{}

	backend := NewLocalBackend(configPath, "wg0", runner)
	status, err := backend.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if status != "interface: wg0" {
		t.Fatalf("상태 = %q, 예상값 = %q", status, "interface: wg0")
	}

	if len(runner.calls) != 1 {
		t.Fatalf("명령 실행 횟수 = %d, 예상값 = 1", len(runner.calls))
	}

	if runner.calls[0] != "wg show wg0" {
		t.Fatalf("첫 번째 명령 = %q", runner.calls[0])
	}

}
