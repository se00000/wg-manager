package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/se00000/wg-manager/internal/gateway"
	"github.com/se00000/wg-manager/internal/wireguard"
)

// /tmp은 모든 사용자가 접근 가능하고 재부팅 시 사라지므로,
// 개인키가 담긴 설정은 root 전용인 /etc/wireguard에 저장합니다 (실행 시 sudo 필요)
const configPath = "/etc/wireguard/wg0.conf"

var cliBackend gateway.Backend = gateway.NewLocalBackend(
	configPath, wireguard.WGInterface, gateway.ExecCommandRunner{},
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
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
		if len(os.Args) < 4 {
			fmt.Println("사용법: wg-manager add-peer [이름] [클라이언트 공개키]")
			return
		}
		cmdAddPeer(os.Args[2], os.Args[3])
	case "generate-key":
		cmdGenerateKey()
	case "migrate-state":
		if len(os.Args) != 3 || os.Args[2] != "--drop-client-private-keys" {
			fmt.Println("사용법: wg-manager migrate-state --drop-client-private-keys")
			return
		}
		cmdMigrateState()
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
		printUsage()
	}
}

func printUsage() {
	fmt.Println("사용법: wg-manager [up|down|status|generate-key|add-peer|remove-peer|list-peers|client-config|migrate-state]")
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

	iface := wireguard.InterfaceConfig{
		PrivateKey: state.PrivateKey,
		Address:    state.Address,
		ListenPort: state.ListenPort,
		PostUp:     wireguard.DefaultPostUp,
		PostDown:   wireguard.DefaultPostDown,
	}
	config := wireguard.GenerateConfig(iface, peers)

	// 인터페이스 활성화
	if err := cliBackend.Start(context.Background(), config); err != nil {
		fmt.Println("❌ 인터페이스 활성화 에러:", err)
		return
	}
	fmt.Println("✅ 인터페이스 활성화 완료!")
}

func cmdDown() {
	if err := cliBackend.Down(context.Background()); err != nil {
		fmt.Println("❌ 인터페이스 비활성화 에러:", err)
		return
	}
	fmt.Println("✅ 인터페이스 비활성화 완료!")
}

func cmdStatus() {
	state, err := cliBackend.Status(context.Background())

	if err != nil {
		fmt.Println("상태 조회 에러:", err)
		return
	}
	fmt.Print(state)
}

func cmdGenerateKey() {
	keys, err := wireguard.GenerateKeyPair()
	if err != nil {
		fmt.Println("❌ 키 생성 에러:", err)
		return
	}
	fmt.Println("⚠️  이 명령은 등록할 클라이언트 기기에서 실행하고 개인키를 공유하지 마세요.")
	fmt.Println("개인키:", keys.PrivateKey)
	fmt.Println("공개키:", keys.PublicKey)
}

func cmdMigrateState() {
	removed, err := wireguard.DropLegacyClientPrivateKeys()
	if err != nil {
		fmt.Println("❌ 상태 마이그레이션 에러:", err)
		return
	}
	if removed == 0 {
		fmt.Println("✅ 제거할 기존 클라이언트 개인키가 없습니다.")
		return
	}
	fmt.Printf("✅ 기존 클라이언트 개인키 %d개를 상태 파일에서 제거했습니다.\n", removed)
}

func cmdAddPeer(name, publicKey string) {
	var peer *wireguard.PeerState
	err := wireguard.UpdateState(func(state *wireguard.ServerState) error {
		var registerErr error
		peer, registerErr = wireguard.RegisterPeer(state, name, publicKey)
		return registerErr
	})
	if err != nil {
		fmt.Println("❌ 피어 등록 에러:", err)
		return
	}

	fmt.Println("✅ 피어 추가 완료!")
	fmt.Println("  이름:", peer.Name)
	fmt.Println("  공개키:", peer.PublicKey)
	fmt.Println("  IP:", peer.AllowedIPs)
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

	config := wireguard.GenerateClientConfigTemplate(state, target)
	fmt.Println(config)
	fmt.Println("⚠️  PrivateKey 자리표시자는 클라이언트 기기에서 생성한 개인키로 교체하세요.")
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
	if err := wireguard.ValidatePeerName(name); err != nil {
		fmt.Println("❌ 피어 이름 에러:", err)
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
	if errors.Is(err, wireguard.ErrPeerNotFound) {
		fmt.Println("❌ 피어를 찾을 수 없음:", name)
		return
	}
	if err != nil {
		fmt.Println("❌ 상태 저장 에러:", err)
		return
	}

	fmt.Println("✅ 피어 삭제 완료:", name)
}
