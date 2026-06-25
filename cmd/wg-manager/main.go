package main

import (
	"fmt"
	"os"

	"github.com/se00000/wg-manager/internal/wireguard"
)

const configPath = "/tmp/wg0.conf"

func main() {
	if len(os.Args) < 2 {
		fmt.Println("사용법: wg-manager [up|down|status]")
		return
	}

	switch os.Args[1] {
	case "up":
		cmdUp()
	case "down":
		cmdDown()
	case "status":
		cmdStatus()
	case "add-peer":
		if len(os.Args) < 3 {
			fmt.Println("사용법: wg-manager add-peer [이름]")
			return
		}
		cmdAddPeer(os.Args[2])
	case "client-config":
		if len(os.Args) < 3 {
			fmt.Println("사용법: wg-manager client-config [이름]")
			return
		}
		cmdClientConfig(os.Args[2])
	case "list-peers":
		cmdListPeers()
	case "remove-peer":
		if len(os.Args) < 3 {
			fmt.Println("사용법: wg-manager remove-peer [이름]")
			return
		}
		cmdRemovePeer(os.Args[2])
	default:
		fmt.Println("알 수 없는 명령어:", os.Args[1])
		fmt.Println("사용법: wg-manager [up|down|status]")
	}
}

func cmdUp() {
	// 저장된 상태 불러오기, 없으면 새로 생성
	state, err := wireguard.LoadState()
	if err != nil {
		fmt.Println("저장된 설정 없음, 새로 생성합니다...")

		serverKeys, err := wireguard.GenerateKeyPair()
		if err != nil {
			fmt.Println("서버 키 생성 에러:", err)
			return
		}

		state = &wireguard.ServerState{
			PrivateKey: serverKeys.PrivateKey,
			PublicKey:  serverKeys.PublicKey,
			Address:    "10.0.0.1/24",
			ListenPort: 51820,
			Peers:      []wireguard.PeerState{},
		}

		if err := wireguard.SaveState(state); err != nil {
			fmt.Println("상태 저장 에러:", err)
			return
		}
		fmt.Println("✅ 새 설정 저장 완료")
	} else {
		fmt.Println("✅ 기존 설정 불러옴")
	}

	// PeerState → PeerConfig 변환
	peers := make([]wireguard.PeerConfig, len(state.Peers))
	for i, p := range state.Peers {
		peers[i] = wireguard.PeerConfig{
			PublicKey:  p.PublicKey,
			AllowedIPs: p.AllowedIPs,
		}
	}

	// config 생성 및 저장
	iface := wireguard.InterfaceConfig{
		PrivateKey: state.PrivateKey,
		Address:    state.Address,
		ListenPort: state.ListenPort,
	}
	config := wireguard.GenerateConfig(iface, peers)

	if err := wireguard.SaveConfig(configPath, config); err != nil {
		fmt.Println("파일 저장 에러:", err)
		return
	}

	// 인터페이스 활성화
	if err := wireguard.InterfaceUp(configPath); err != nil {
		fmt.Println("❌ 인터페이스 활성화 에러:", err)
		return
	}
	fmt.Println("✅ 인터페이스 활성화 완료!")
}

func cmdDown() {
	if err := wireguard.InterfaceDown(configPath); err != nil {
		fmt.Println("❌ 인터페이스 비활성화 에러:", err)
		return
	}
	fmt.Println("✅ 인터페이스 비활성화 완료!")
}

func cmdStatus() {
	wireguard.ShowStatus()
}

func cmdAddPeer(name string) {
	state, err := wireguard.LoadState()
	if err != nil {
		fmt.Println("❌ 설정 파일 없음. 먼저 'up'을 실행해주세요.")
		return
	}

	// 이름 중복 체크
	for _, p := range state.Peers {
		if p.Name == name {
			fmt.Println("❌ 이미 존재하는 피어 이름:", name)
			return
		}
	}

	// 새 피어 키 생성
	keys, err := wireguard.GenerateKeyPair()
	if err != nil {
		fmt.Println("❌ 키 생성 에러:", err)
		return
	}

	// IP 자동 할당 (10.0.0.2부터 순서대로)
	ip := fmt.Sprintf("10.0.0.%d/32", len(state.Peers)+2)

	peer := wireguard.PeerState{
		Name:       name,
		PrivateKey: keys.PrivateKey,
		PublicKey:  keys.PublicKey,
		AllowedIPs: ip,
	}

	state.Peers = append(state.Peers, peer)

	if err := wireguard.SaveState(state); err != nil {
		fmt.Println("❌ 상태 저장 에러:", err)
		return
	}

	fmt.Println("✅ 피어 추가 완료!")
	fmt.Println("  이름:", name)
	fmt.Println("  공개키:", keys.PublicKey)
	fmt.Println("  IP:", ip)
}

func cmdClientConfig(name string) {
	state, err := wireguard.LoadState()
	if err != nil {
		fmt.Println("❌ 설정 파일 없음. 먼저 'up'을 실행해주세요.")
		return
	}

	// 이름으로 피어 찾기
	var target *wireguard.PeerState
	for i, p := range state.Peers {
		if p.Name == name {
			target = &state.Peers[i]
			break
		}
	}

	if target == nil {
		fmt.Println("❌ 피어를 찾을 수 없음:", name)
		return
	}

	fmt.Printf(`[Interface]
PrivateKey = %s
Address = %s

[Peer]
PublicKey = %s
Endpoint = <서버IP>:51820
AllowedIPs = 0.0.0.0/0
`, target.PrivateKey, target.AllowedIPs, state.PublicKey)
}

func cmdListPeers() {
	state, err := wireguard.LoadState()
	if err != nil {
		fmt.Println("❌ 설정 파일 없음. 먼저 'up'을 실행해주세요.")
		return
	}

	if len(state.Peers) == 0 {
		fmt.Println("등록된 피어가 없습니다.")
		return
	}

	fmt.Printf("총 %d개의 피어:\n\n", len(state.Peers))
	for i, p := range state.Peers {
		fmt.Printf("[%d] %s\n", i+1, p.Name)
		fmt.Printf("    공개키: %s\n", p.PublicKey)
		fmt.Printf("    IP: %s\n\n", p.AllowedIPs)
	}
}
func cmdRemovePeer(name string) {
	state, err := wireguard.LoadState()
	if err != nil {
		fmt.Println("❌ 설정 파일 없음. 먼저 'up'을 실행해주세요.")
		return
	}

	// 이름으로 피어 찾아서 제거
	found := false
	newPeers := []wireguard.PeerState{}
	for _, p := range state.Peers {
		if p.Name == name {
			found = true
			continue
		}
		newPeers = append(newPeers, p)
	}

	if !found {
		fmt.Println("❌ 피어를 찾을 수 없음:", name)
		return
	}

	state.Peers = newPeers

	if err := wireguard.SaveState(state); err != nil {
		fmt.Println("❌ 상태 저장 에러:", err)
		return
	}

	fmt.Println("✅ 피어 삭제 완료:", name)
}