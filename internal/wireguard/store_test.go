package wireguard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestLoadStateMigratesLegacyPeerPrivateKeys(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(stateDirEnv, dir)
	legacy := `{
  "private_key": "SERVER_PRIVATE",
  "public_key": "SERVER_PUBLIC",
  "address": "10.0.0.1/24",
  "listen_port": 51820,
  "peers": [{
    "name": "alice",
    "private_key": "CLIENT_PRIVATE_MUST_BE_REMOVED",
    "public_key": "CLIENT_PUBLIC",
    "allowed_ips": "10.0.0.2/32"
  }]
}`
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}

	if _, err := LoadState(); !errors.Is(err, ErrLegacyClientPrivateKeys) {
		t.Fatalf("legacy state must require explicit migration, got %v", err)
	}
	beforeMigration, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(beforeMigration), "CLIENT_PRIVATE_MUST_BE_REMOVED") {
		t.Fatal("LoadState must not silently delete a client private key")
	}

	removed, err := DropLegacyClientPrivateKeys()
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("expected one removed key, got %d", removed)
	}
	state, err := LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Peers) != 1 || state.Peers[0].PublicKey != "CLIENT_PUBLIC" {
		t.Fatalf("peer was not preserved: %#v", state.Peers)
	}

	migrated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(migrated), "CLIENT_PRIVATE_MUST_BE_REMOVED") ||
		strings.Contains(string(migrated), `"private_key": "CLIENT_`) {
		t.Fatalf("client private key remained after migration:\n%s", migrated)
	}
	if !strings.Contains(string(migrated), "SERVER_PRIVATE") {
		t.Fatal("server private key must be preserved")
	}
}

func TestSaveStateDoesNotPersistClientPrivateKeyField(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(stateDirEnv, dir)
	state := &ServerState{
		PrivateKey: "SERVER_PRIVATE",
		Peers: []PeerState{{
			Name:       "alice",
			PublicKey:  "CLIENT_PUBLIC",
			AllowedIPs: "10.0.0.2/32",
		}},
	}
	if err := SaveState(state); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(data), `"private_key"`) != 1 {
		t.Fatalf("only the server private key may be persisted:\n%s", data)
	}
}

func TestConcurrentStateUpdatesDoNotLosePeersOrReuseIPs(t *testing.T) {
	t.Setenv(stateDirEnv, t.TempDir())
	if err := SaveState(&ServerState{Address: "10.0.0.1/24"}); err != nil {
		t.Fatal(err)
	}

	const peerCount = 20
	var wait sync.WaitGroup
	errorsFound := make(chan error, peerCount)
	for i := 0; i < peerCount; i++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			err := UpdateState(func(state *ServerState) error {
				_, err := RegisterPeer(state, fmt.Sprintf("device-%d", index), testPublicKey(byte(index+1)))
				return err
			})
			if err != nil {
				errorsFound <- err
			}
		}(i)
	}
	wait.Wait()
	close(errorsFound)
	for err := range errorsFound {
		t.Errorf("concurrent update failed: %v", err)
	}

	state, err := LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Peers) != peerCount {
		t.Fatalf("expected %d peers, got %d", peerCount, len(state.Peers))
	}
	addresses := make(map[string]bool, peerCount)
	for _, peer := range state.Peers {
		if addresses[peer.AllowedIPs] {
			t.Fatalf("duplicate address assigned: %s", peer.AllowedIPs)
		}
		addresses[peer.AllowedIPs] = true
	}
}
