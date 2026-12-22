package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/se00000/wg-manager/internal/detect"
	"github.com/se00000/wg-manager/internal/gateway"
	"github.com/se00000/wg-manager/internal/wireguard"
)

var apiBackend gateway.Backend = gateway.NewLocalBackend(wireguard.ConfigPath, wireguard.WGInterface, gateway.ExecCommandRunner{})

func main() {
	http.HandleFunc("/api/up", authMiddleware(handleUp))
	http.HandleFunc("/api/down", authMiddleware(handleDown))
	http.HandleFunc("/api/status", authMiddleware(handleStatus))
	http.HandleFunc("/api/peers/", authMiddleware(handlePeers))
	http.HandleFunc("/api/peers", authMiddleware(handlePeers))
	http.HandleFunc("/api/alerts", authMiddleware(handleAlerts))

	if err := startDetection(context.Background()); err != nil {
		fmt.Println("❌ 이상행동 탐지 시작 에러:", err)
		os.Exit(1)
	}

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

	config := wireguard.ServerConfig(state)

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

	peer, err := gateway.AddPeer(r.Context(), apiBackend, body.Name, body.PublicKey)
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
	if errors.Is(err, gateway.ErrApply) {
		jsonResponse(w, 500, map[string]string{"error": err.Error()})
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

	err := gateway.RemovePeer(r.Context(), apiBackend, name)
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
	if errors.Is(err, gateway.ErrApply) {
		jsonResponse(w, 500, map[string]string{"error": err.Error()})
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

// startDetection은 피어 이상행동 탐지를 백그라운드에서 시작합니다.
func startDetection(ctx context.Context) error {
	config, err := detect.ConfigFromEnv()
	if err != nil {
		return err
	}
	monitor, err := detect.NewMonitor(config, apiBackend.Dump)
	if err != nil {
		return err
	}
	go monitor.Run(ctx)
	return nil
}

func handleAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonResponse(w, 405, map[string]string{"error": "GET만 허용"})
		return
	}
	alerts, err := detect.LoadAlerts()
	if err != nil {
		jsonResponse(w, 500, map[string]string{"error": "알림 파일 처리 실패"})
		return
	}
	jsonResponse(w, 200, alerts)
}
