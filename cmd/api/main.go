package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"crypto/subtle"

	"github.com/se00000/wg-manager/internal/wireguard"
)

const configPath = "/tmp/wg0.conf"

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

func handleUp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResponse(w, 405, map[string]string{"error": "POST만 허용"})
		return
	}

	state, err := wireguard.LoadState()
	if err != nil {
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
	}
	config := wireguard.GenerateConfig(iface, peers)
	wireguard.SaveConfig(configPath, config)

	if err := wireguard.InterfaceUp(configPath); err != nil {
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

	if err := wireguard.InterfaceDown(configPath); err != nil {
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
		jsonResponse(w, 404, map[string]string{"error": "설정 없음"})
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
		jsonResponse(w, 404, map[string]string{"error": "설정 없음"})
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
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Name == "" {
		jsonResponse(w, 400, map[string]string{"error": "name 필드 필요"})
		return
	}

	state, err := wireguard.LoadState()
	if err != nil {
		jsonResponse(w, 404, map[string]string{"error": "설정 없음. 먼저 /api/up 호출"})
		return
	}

	for _, p := range state.Peers {
		if p.Name == body.Name {
			jsonResponse(w, 409, map[string]string{"error": "이미 존재하는 피어"})
			return
		}
	}

	keys, err := wireguard.GenerateKeyPair()
	if err != nil {
		jsonResponse(w, 500, map[string]string{"error": "키 생성 실패"})
		return
	}

	ip := fmt.Sprintf("10.0.0.%d/32", len(state.Peers)+2)
	peer := wireguard.PeerState{
		Name:       body.Name,
		PrivateKey: keys.PrivateKey,
		PublicKey:  keys.PublicKey,
		AllowedIPs: ip,
	}

	state.Peers = append(state.Peers, peer)
	if err := wireguard.SaveState(state); err != nil {
    	jsonResponse(w, 500, map[string]string{"error": "상태 저장 실패"})
    	return
	}

	jsonResponse(w, 201, peer)
}

func deletePeer(w http.ResponseWriter, r *http.Request, name string) {
	state, err := wireguard.LoadState()
	if err != nil {
		jsonResponse(w, 404, map[string]string{"error": "설정 없음"})
		return
	}

	found := false
	newPeers := []wireguard.PeerState{}
	for _, p := range state.Peers {
		if p.Name == name {
			found = true
		} else {
			newPeers = append(newPeers, p)
		}
	}

	if !found {
		jsonResponse(w, 404, map[string]string{"error": "피어 없음"})
		return
	}

	state.Peers = newPeers
	wireguard.SaveState(state)
	jsonResponse(w, 200, map[string]string{"status": "deleted", "name": name})
}

func getPeerConfig(w http.ResponseWriter, r *http.Request, name string) {
	state, err := wireguard.LoadState()
	if err != nil {
		jsonResponse(w, 404, map[string]string{"error": "설정 없음"})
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

	// 클라이언트용 .conf 내용 생성
	config := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s
DNS = 1.1.1.1

[Peer]
PublicKey = %s
Endpoint = <서버IP>:%d
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
`, target.PrivateKey, target.AllowedIPs, state.PublicKey, state.ListenPort)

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