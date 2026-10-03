package wireguard

import (
	"encoding/base64"
	"errors"
	"testing"
)

func testPublicKey(seed byte) string {
	key := make([]byte, 32)
	for i := range key {
		key[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(key)
}

func TestRegisterPeerStoresOnlyPublicKey(t *testing.T) {
	state := &ServerState{Address: "10.0.0.1/24"}
	peer, err := RegisterPeer(state, "alice-laptop", testPublicKey(1))
	if err != nil {
		t.Fatal(err)
	}
	if peer.Name != "alice-laptop" || peer.AllowedIPs != "10.0.0.2/32" {
		t.Fatalf("unexpected peer: %#v", peer)
	}
}

func TestRegisterPeerRejectsInvalidInput(t *testing.T) {
	state := &ServerState{Address: "10.0.0.1/24"}
	if _, err := RegisterPeer(state, "../../bad", testPublicKey(1)); err == nil {
		t.Fatal("unsafe peer name must be rejected")
	}
	if _, err := RegisterPeer(state, "alice", "not-a-wireguard-key"); err == nil {
		t.Fatal("invalid public key must be rejected")
	}
	zeroKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if _, err := RegisterPeer(state, "alice", zeroKey); err == nil {
		t.Fatal("all-zero public key must be rejected")
	}
}

func TestRegisterPeerRejectsDuplicateNameAndKey(t *testing.T) {
	key := testPublicKey(1)
	state := &ServerState{Address: "10.0.0.1/24"}
	if _, err := RegisterPeer(state, "alice", key); err != nil {
		t.Fatal(err)
	}
	if _, err := RegisterPeer(state, "alice", testPublicKey(2)); !errors.Is(err, ErrPeerExists) {
		t.Fatalf("expected ErrPeerExists, got %v", err)
	}
	if _, err := RegisterPeer(state, "bob", key); err == nil {
		t.Fatal("duplicate public key must be rejected")
	}
}

func TestAllocatePeerIPReusesGapWithoutCollision(t *testing.T) {
	state := &ServerState{
		Address: "10.0.0.1/24",
		Peers: []PeerState{
			{Name: "existing", PublicKey: testPublicKey(1), AllowedIPs: "10.0.0.3/32"},
		},
	}
	got, err := AllocatePeerIP(state)
	if err != nil {
		t.Fatal(err)
	}
	if got != "10.0.0.2/32" {
		t.Fatalf("expected first free address, got %q", got)
	}
}

func TestAllocatePeerIPReportsFullSubnet(t *testing.T) {
	state := &ServerState{
		Address: "10.0.0.1/30",
		Peers: []PeerState{
			{Name: "existing", PublicKey: testPublicKey(1), AllowedIPs: "10.0.0.2/32"},
		},
	}
	if _, err := AllocatePeerIP(state); !errors.Is(err, ErrNoAvailableIP) {
		t.Fatalf("expected ErrNoAvailableIP, got %v", err)
	}
}
