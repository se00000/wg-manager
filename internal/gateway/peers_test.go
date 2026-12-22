package gateway

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/se00000/wg-manager/internal/wireguard"
)

// recordingBackend는 Sync로 받은 설정을 기록합니다.
type recordingBackend struct {
	Backend
	configs []string
	onSync  func(ctx context.Context) error
}

func (b *recordingBackend) Sync(ctx context.Context, config string) error {
	b.configs = append(b.configs, config)
	if b.onSync != nil {
		return b.onSync(ctx)
	}
	return nil
}

func peerKey(seed byte) string {
	key := make([]byte, 32)
	for i := range key {
		key[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(key)
}

func saveAlice(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("WG_STATE_DIR", dir)
	if err := wireguard.SaveState(&wireguard.ServerState{
		Address: "10.0.0.1/24",
		Peers:   []wireguard.PeerState{{Name: "alice", PublicKey: peerKey(1), AllowedIPs: "10.0.0.2/32"}},
	}); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "state.json")
}

func savedNames(t *testing.T) []string {
	t.Helper()
	state, err := wireguard.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, peer := range state.Peers {
		names = append(names, peer.Name)
	}
	return names
}

func TestAddAndRemovePeerSyncWholeConfig(t *testing.T) {
	saveAlice(t)
	backend := &recordingBackend{}
	if _, err := AddPeer(context.Background(), backend, "bob", peerKey(2)); err != nil {
		t.Fatal(err)
	}
	if err := RemovePeer(context.Background(), backend, "alice"); err != nil {
		t.Fatal(err)
	}
	added, removed := backend.configs[0], backend.configs[1]
	if !strings.Contains(added, peerKey(1)) || !strings.Contains(added, peerKey(2)) {
		t.Fatalf("config after add must contain both peers:\n%s", added)
	}
	if strings.Contains(removed, peerKey(1)) || !strings.Contains(removed, peerKey(2)) {
		t.Fatalf("config after remove must contain only bob:\n%s", removed)
	}
	if got := savedNames(t); !reflect.DeepEqual(got, []string{"bob"}) {
		t.Fatalf("saved peers = %v", got)
	}
}

func TestSyncFailureKeepsSavedPeersAndRestoresConfig(t *testing.T) {
	saveAlice(t)
	ctx, cancel := context.WithCancel(context.Background())
	backend := &recordingBackend{onSync: func(ctx context.Context) error {
		cancel() // 요청이 중간에 끊긴 상황
		return ctx.Err()
	}}
	if _, err := AddPeer(ctx, backend, "bob", peerKey(2)); !errors.Is(err, ErrApply) {
		t.Fatalf("add: expected ErrApply, got %v", err)
	}
	if len(backend.configs) != 2 || strings.Contains(backend.configs[1], peerKey(2)) {
		t.Fatalf("failed add must restore the previous config: %q", backend.configs)
	}
	if err := RemovePeer(ctx, backend, "alice"); !errors.Is(err, ErrApply) {
		t.Fatalf("remove: expected ErrApply, got %v", err)
	}
	if got := savedNames(t); !reflect.DeepEqual(got, []string{"alice"}) {
		t.Fatalf("saved peers changed: %v", got)
	}
}

func TestAddPeerRestoresConfigWhenSaveFails(t *testing.T) {
	path := saveAlice(t)
	backend := &recordingBackend{}
	backend.onSync = func(context.Context) error {
		if len(backend.configs) > 1 {
			return nil
		}
		// 반영 직후 상태 파일 자리를 디렉토리로 바꿔 저장을 실패시킵니다.
		return errors.Join(os.Remove(path), os.Mkdir(path, 0700))
	}
	if _, err := AddPeer(context.Background(), backend, "bob", peerKey(2)); err == nil {
		t.Fatal("expected a save error")
	}
	if len(backend.configs) != 2 || strings.Contains(backend.configs[1], peerKey(2)) {
		t.Fatalf("unsaved peer was left in the config: %q", backend.configs)
	}
}

func TestInvalidPeerChangesDoNotSync(t *testing.T) {
	saveAlice(t)
	backend := &recordingBackend{}
	if err := RemovePeer(context.Background(), backend, "nobody"); !errors.Is(err, wireguard.ErrPeerNotFound) {
		t.Fatalf("expected ErrPeerNotFound, got %v", err)
	}
	if _, err := AddPeer(context.Background(), backend, "alice", peerKey(2)); !errors.Is(err, wireguard.ErrPeerExists) {
		t.Fatalf("expected ErrPeerExists, got %v", err)
	}
	if len(backend.configs) != 0 {
		t.Fatalf("unexpected sync: %q", backend.configs)
	}
}

func TestDownInterfaceOnlySavesConfig(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "wg0.conf")
	runner := &syncTestRunner{interfaces: "wg01\n"} // wg0과 다른 인터페이스
	backend := NewLocalBackend(configPath, "wg0", runner)
	if err := backend.Sync(context.Background(), "new configuration"); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(configPath); err != nil || string(data) != "new configuration" {
		t.Fatalf("config = %q, %v", data, err)
	}
	if !reflect.DeepEqual(runner.calls, []string{"wg show interfaces"}) {
		t.Fatalf("must not touch an interface that is down: %q", runner.calls)
	}
	if _, err := backend.Dump(context.Background()); !errors.Is(err, ErrInterfaceDown) {
		t.Fatalf("expected ErrInterfaceDown, got %v", err)
	}
}
