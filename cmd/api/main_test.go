package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/se00000/wg-manager/internal/wireguard"
)

func apiTestPublicKey() string {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return base64.StdEncoding.EncodeToString(key)
}

func TestAddPeerAcceptsPublicKeyAndNeverReturnsPrivateKey(t *testing.T) {
	t.Setenv("WG_STATE_DIR", t.TempDir())
	if err := wireguard.SaveState(&wireguard.ServerState{
		PrivateKey: "SERVER_PRIVATE",
		PublicKey:  "SERVER_PUBLIC",
		Address:    "10.0.0.1/24",
		ListenPort: 51820,
	}); err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(map[string]string{
		"name":       "alice-laptop",
		"public_key": apiTestPublicKey(),
	})
	request := httptest.NewRequest(http.MethodPost, "/api/peers", strings.NewReader(string(body)))
	response := httptest.NewRecorder()
	addPeer(response, request)

	if response.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "private_key") {
		t.Fatalf("response leaked a private key field: %s", response.Body.String())
	}
	state, err := wireguard.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Peers) != 1 || state.Peers[0].PublicKey != apiTestPublicKey() {
		t.Fatalf("public key was not registered: %#v", state.Peers)
	}
}

func TestAddPeerRejectsMissingOrInvalidPublicKey(t *testing.T) {
	t.Setenv("WG_STATE_DIR", t.TempDir())
	for _, body := range []string{
		`{"name":"alice"}`,
		`{"name":"alice","public_key":"invalid"}`,
	} {
		request := httptest.NewRequest(http.MethodPost, "/api/peers", strings.NewReader(body))
		response := httptest.NewRecorder()
		addPeer(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d", body, response.Code)
		}
	}
}

func TestPeerConfigEndpointReturnsTemplateWithoutPrivateKey(t *testing.T) {
	t.Setenv("WG_STATE_DIR", t.TempDir())
	t.Setenv("WG_ENDPOINT", "vpn.example.com")
	if err := wireguard.SaveState(&wireguard.ServerState{
		PrivateKey: "SERVER_PRIVATE",
		PublicKey:  "SERVER_PUBLIC",
		Address:    "10.0.0.1/24",
		ListenPort: 51820,
		Peers: []wireguard.PeerState{{
			Name:       "alice-laptop",
			PublicKey:  apiTestPublicKey(),
			AllowedIPs: "10.0.0.2/32",
		}},
	}); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodGet, "/api/peers/alice-laptop/config", nil)
	response := httptest.NewRecorder()
	getPeerConfig(response, request, "alice-laptop")
	if response.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", response.Code, response.Body.String())
	}
	config := response.Body.String()
	if !strings.Contains(config, wireguard.ClientPrivateKeyPlaceholder) {
		t.Fatalf("config must contain a local private-key placeholder: %s", config)
	}
	if strings.Contains(config, "SERVER_PRIVATE") {
		t.Fatalf("config leaked the server private key: %s", config)
	}
}
