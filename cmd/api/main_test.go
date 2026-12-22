package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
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

// fakeDevice는 실제 wg 명령 대신 호출된 공개키를 기록합니다.
type fakeDevice struct {
	err     error
	added   []string
	removed []string
}

func (d *fakeDevice) SetPeer(publicKey, allowedIPs string) error {
	d.added = append(d.added, publicKey)
	return d.err
}

func (d *fakeDevice) RemovePeer(publicKey string) error {
	d.removed = append(d.removed, publicKey)
	return d.err
}

func useFakeDevice(t *testing.T, device *fakeDevice) {
	t.Helper()
	previous := wireguard.Device
	wireguard.Device = device
	t.Cleanup(func() { wireguard.Device = previous })
}

func TestDeletePeerRevokesLiveAccess(t *testing.T) {
	for _, test := range []struct {
		name      string
		deviceErr error
		status    int
		remaining int
	}{
		{"revoked", nil, http.StatusOK, 0},
		{"revocation failed", errors.New("boom"), http.StatusInternalServerError, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("WG_STATE_DIR", t.TempDir())
			device := &fakeDevice{err: test.deviceErr}
			useFakeDevice(t, device)
			if err := wireguard.SaveState(&wireguard.ServerState{
				Address: "10.0.0.1/24",
				Peers: []wireguard.PeerState{{
					Name: "alice", PublicKey: apiTestPublicKey(), AllowedIPs: "10.0.0.2/32",
				}},
			}); err != nil {
				t.Fatal(err)
			}

			response := httptest.NewRecorder()
			deletePeer(response, httptest.NewRequest(http.MethodDelete, "/api/peers/alice", nil), "alice")
			if response.Code != test.status {
				t.Fatalf("expected %d, got %d: %s", test.status, response.Code, response.Body.String())
			}
			if len(device.removed) != 1 || device.removed[0] != apiTestPublicKey() {
				t.Fatalf("peer was not removed from the device: %q", device.removed)
			}
			state, err := wireguard.LoadState()
			if err != nil {
				t.Fatal(err)
			}
			if len(state.Peers) != test.remaining {
				t.Fatalf("expected %d saved peers, got %#v", test.remaining, state.Peers)
			}
		})
	}
}

func TestAddPeerAcceptsPublicKeyAndNeverReturnsPrivateKey(t *testing.T) {
	t.Setenv("WG_STATE_DIR", t.TempDir())
	device := &fakeDevice{}
	useFakeDevice(t, device)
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
	if len(device.added) != 1 || device.added[0] != apiTestPublicKey() {
		t.Fatalf("peer was not applied to the device: %q", device.added)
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
