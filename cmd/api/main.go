package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/se00000/wg-manager/internal/gateway"
	"github.com/se00000/wg-manager/internal/wireguard"
)

// /tmp은 모든 사용자가 접근 가능하고 재부팅 시 사라지므로,
// 개인키가 담긴 설정은 root 전용인 /etc/wireguard에 저장합니다 (실행 시 sudo 필요)
const configPath = "/etc/wireguard/wg0.conf"

var apiBackend gateway.Backend = gateway.NewLocalBackend(configPath, wireguard.WGInterface, gateway.ExecCommandRunner{})

func main() {
	http.HandleFunc("/api/up", authMiddleware(handleUp))
	http.HandleFunc("/api/down", authMiddleware(handleDown))
	http.HandleFunc("/api/status", authMiddleware(handleStatus))
	http.HandleFunc("/api/peers/", authMiddleware(handlePeers))
	http.HandleFunc("/api/peers", authMiddleware(handlePeers))

	fmt.Println("✅ API 서버 시작: http://localhost:8080")
	http.ListenAndServe("127.0.0.1:8080", nil)
}

// JSON 응답 헬퍼
func jsonResponse(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

func stateErrorResponse(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, os.ErrNotExist):
		jsonResponse(w, http.StatusNotFound, map[string]string{"error": "설정 없음"})
	case errors.Is(err, wireguard.ErrLegacyClientPrivateKeys):
		jsonResponse(w, http.StatusConflict, map[string]string{
			"error": "기존 클라이언트 개인키 마이그레이션 필요",
		})
	default:
		jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": "상태 파일 처리 실패"})
	}
}

func handleUp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResponse(w, 405, map[string]string{"error": "POST만 허용"})
		return
	}

	state, err := wireguard.LoadState()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			stateErrorResponse(w, err)
			return
		}
		keys, err := wireguard.GenerateKeyPair()
		if err != nil {
			jsonResponse(w, 500, map[string]string{"error": "키 생성 실패"})
			return
		}
		state = &wireguard.ServerState{
			PrivateKey: keys.PrivateKey,
			PublicKey:  keys.PublicKey,
			Address:    "10.0.0.1/24",
			ListenPort: 51820,
			Peers:      []wireguard.PeerState{},
		}
		if err := wireguard.SaveState(state); err != nil {
			jsonResponse(w, 500, map[string]string{"error": "상태 저장 실패"})
			return
		}
	}

	peers := make([]wireguard.PeerConfig, len(state.Peers))
	for i, p := range state.Peers {
		peers[i] = wireguard.PeerConfig{
			PublicKey:  p.PublicKey,
			AllowedIPs: p.AllowedIPs,
		}
	}

	iface := wireguard.InterfaceConfig{
		PrivateKey: state.PrivateKey,
		Address:    state.Address,
		ListenPort: state.ListenPort,
		PostUp:     wireguard.DefaultPostUp,
		PostDown:   wireguard.DefaultPostDown,
	}
	config := wireguard.GenerateConfig(iface, peers)

	if err := apiBackend.Start(r.Context(), config); err != nil {
		jsonResponse(w, 500, map[string]string{"error": err.Error()})
		return
	}

	jsonResponse(w, 200, map[string]string{"status": "up"})
}

func handleDown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResponse(w, 405, map[string]string{"error": "POST만 허용"})
		return
	}

	if err := apiBackend.Down(r.Context()); err != nil {
		jsonResponse(w, 500, map[string]string{"error": err.Error()})
		return
	}

	jsonResponse(w, 200, map[string]string{"status": "down"})
}

func handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonResponse(w, 405, map[string]string{"error": "GET만 허용"})
		return
	}

	state, err := wireguard.LoadState()
	if err != nil {
		stateErrorResponse(w, err)
		return
	}

	jsonResponse(w, 200, map[string]any{
		"public_key":  state.PublicKey,
		"address":     state.Address,
		"listen_port": state.ListenPort,
		"peer_count":  len(state.Peers),
	})
}

func handlePeers(w http.ResponseWriter, r *http.Request) {
	// /api/peers/{name} 형태인지 확인
	// path: /api/peers 또는 /api/peers/
	path := r.URL.Path
	prefix := "/api/peers/"

	if path == "/api/peers" || path == "/api/peers/" {
		// 컬렉션 엔드포인트
		switch r.Method {
		case http.MethodGet:
			listPeers(w, r)
		case http.MethodPost:
			addPeer(w, r)
		default:
			jsonResponse(w, 405, map[string]string{"error": "GET/POST만 허용"})
		}
		return
	}

	// /api/peers/{name} 또는 /api/peers/{name}/config
	rest := strings.TrimPrefix(path, prefix)

	if strings.HasSuffix(rest, "/config") {
		name := strings.TrimSuffix(rest, "/config")
		if r.Method != http.MethodGet {
			jsonResponse(w, 405, map[string]string{"error": "GET만 허용"})
			return
		}
		getPeerConfig(w, r, name)
		return
	}

	// /api/peers/{name} — DELETE
	name := rest
	if r.Method != http.MethodDelete {
		jsonResponse(w, 405, map[string]string{"error": "DELETE만 허용"})
		return
	}
	deletePeer(w, r, name)
}

func listPeers(w http.ResponseWriter, r *http.Request) {
	state, err := wireguard.LoadState()
	if err != nil {
		stateErrorResponse(w, err)
		return
	}

	// private_key 제외하고 응답
	type SafePeer struct {
		Name       string `json:"name"`
		PublicKey  string `json:"public_key"`
		AllowedIPs string `json:"allowed_ips"`
	}

	safePeers := make([]SafePeer, len(state.Peers))
	for i, p := range state.Peers {
		safePeers[i] = SafePeer{
			Name:       p.Name,
			PublicKey:  p.PublicKey,
			AllowedIPs: p.AllowedIPs,
		}
	}

	jsonResponse(w, 200, safePeers)
}

func addPeer(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var body struct {
		Name      string `json:"name"`
		PublicKey string `json:"public_key"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil || body.Name == "" || body.PublicKey == "" {
		jsonResponse(w, 400, map[string]string{"error": "유효한 name과 public_key 필드 필요"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		jsonResponse(w, 400, map[string]string{"error": "JSON 본문은 하나의 객체만 허용"})
		return
	}
	if err := wireguard.ValidatePeerName(body.Name); err != nil {
		jsonResponse(w, 400, map[string]string{"error": err.Error()})
		return
	}
	normalizedKey, err := wireguard.NormalizePublicKey(body.PublicKey)
	if err != nil {
		jsonResponse(w, 400, map[string]string{"error": err.Error()})
		return
	}
	body.PublicKey = normalizedKey

	var peer *wireguard.PeerState
	err = wireguard.UpdateState(func(state *wireguard.ServerState) error {
		var registerErr error
		peer, registerErr = wireguard.RegisterPeer(state, body.Name, body.PublicKey)
		return registerErr
	})
	if errors.Is(err, os.ErrNotExist) {
		jsonResponse(w, 404, map[string]string{"error": "설정 없음. 먼저 /api/up 호출"})
		return
	}
	if errors.Is(err, wireguard.ErrLegacyClientPrivateKeys) {
		stateErrorResponse(w, err)
		return
	}
	if errors.Is(err, wireguard.ErrPeerExists) || errors.Is(err, wireguard.ErrPublicKeyExists) {
		jsonResponse(w, 409, map[string]string{"error": err.Error()})
		return
	}
	if errors.Is(err, wireguard.ErrNoAvailableIP) {
		jsonResponse(w, 409, map[string]string{"error": err.Error()})
		return
	}
	if err != nil {
		jsonResponse(w, 500, map[string]string{"error": "상태 저장 실패"})
		return
	}

	jsonResponse(w, 201, peer)
}

func deletePeer(w http.ResponseWriter, r *http.Request, name string) {
	if err := wireguard.ValidatePeerName(name); err != nil {
		jsonResponse(w, 400, map[string]string{"error": err.Error()})
		return
	}

	err := wireguard.UpdateState(func(state *wireguard.ServerState) error {
		newPeers := make([]wireguard.PeerState, 0, len(state.Peers))
		found := false
		for _, peer := range state.Peers {
			if peer.Name == name {
				found = true
				continue
			}
			newPeers = append(newPeers, peer)
		}
		if !found {
			return wireguard.ErrPeerNotFound
		}
		state.Peers = newPeers
		return nil
	})
	if errors.Is(err, os.ErrNotExist) {
		jsonResponse(w, 404, map[string]string{"error": "설정 없음"})
		return
	}
	if errors.Is(err, wireguard.ErrLegacyClientPrivateKeys) {
		stateErrorResponse(w, err)
		return
	}
	if errors.Is(err, wireguard.ErrPeerNotFound) {
		jsonResponse(w, 404, map[string]string{"error": "피어 없음"})
		return
	}
	if err != nil {
		jsonResponse(w, 500, map[string]string{"error": "상태 저장 실패"})
		return
	}
	jsonResponse(w, 200, map[string]string{"status": "deleted", "name": name})
}

func getPeerConfig(w http.ResponseWriter, r *http.Request, name string) {
	if err := wireguard.ValidatePeerName(name); err != nil {
		jsonResponse(w, 400, map[string]string{"error": err.Error()})
		return
	}
	state, err := wireguard.LoadState()
	if err != nil {
		stateErrorResponse(w, err)
		return
	}

	var target *wireguard.PeerState
	for i, p := range state.Peers {
		if p.Name == name {
			target = &state.Peers[i]
			break
		}
	}

	if target == nil {
		jsonResponse(w, 404, map[string]string{"error": "피어 없음"})
		return
	}

	// 개인키는 서버가 보관하지 않으므로 안전한 템플릿만 반환합니다.
	config := wireguard.GenerateClientConfigTemplate(state, target)

	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%s.conf", name))
	w.WriteHeader(200)
	fmt.Fprint(w, config)
}

func authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		apiKey := os.Getenv("WG_API_KEY")
		if apiKey == "" {
			jsonResponse(w, 500, map[string]string{"error": "서버 API 키 미설정"})
			return
		}

		reqKey := r.Header.Get("X-API-Key")
		if subtle.ConstantTimeCompare([]byte(reqKey), []byte(apiKey)) != 1 {
			jsonResponse(w, 401, map[string]string{"error": "인증 실패"})
			return
		}

		next(w, r)
	}
}
