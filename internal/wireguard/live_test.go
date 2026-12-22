package wireguard

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// fakeWG는 wg 명령 호출을 기록하고 정해진 결과를 돌려줍니다.
type fakeWG struct {
	interfaces string
	showErr    error
	setErr     error
	onSet      func()
	sets       []string
}

func (f *fakeWG) run(args ...string) (string, error) {
	if args[0] == "show" {
		return f.interfaces, f.showErr
	}
	f.sets = append(f.sets, strings.Join(args, " "))
	if f.onSet != nil {
		f.onSet()
	}
	return "", f.setErr
}

func useFakeWG(t *testing.T, fake *fakeWG, peers ...PeerState) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv(stateDirEnv, dir)
	previous := Device
	Device = wgDevice{iface: "wg0", run: fake.run}
	t.Cleanup(func() { Device = previous })
	if err := SaveState(&ServerState{Address: "10.0.0.1/24", Peers: peers}); err != nil {
		t.Fatal(err)
	}
	return dir
}

func peerNames(t *testing.T) []string {
	t.Helper()
	state, err := LoadState()
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, peer := range state.Peers {
		names = append(names, peer.Name)
	}
	return names
}

func testPeers() []PeerState {
	return []PeerState{
		{Name: "alice", PublicKey: testPublicKey(1), AllowedIPs: "10.0.0.2/32"},
		{Name: "bob", PublicKey: testPublicKey(2), AllowedIPs: "10.0.0.3/32"},
	}
}

func TestPeerChangesApplyToRunningInterface(t *testing.T) {
	fake := &fakeWG{interfaces: "wg1 wg0\n"}
	useFakeWG(t, fake, testPeers()...)

	if err := RemovePeer("alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := AddPeer("carol", testPublicKey(3)); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"set wg0 peer " + testPublicKey(1) + " remove",
		"set wg0 peer " + testPublicKey(3) + " allowed-ips 10.0.0.2/32",
	}
	if !reflect.DeepEqual(fake.sets, want) {
		t.Fatalf("unexpected wg calls:\n got %q\nwant %q", fake.sets, want)
	}
	if got := peerNames(t); !reflect.DeepEqual(got, []string{"bob", "carol"}) {
		t.Fatalf("unexpected saved peers: %v", got)
	}
}

func TestPeerChangesOnlySaveStateWhenInterfaceIsDown(t *testing.T) {
	// wg01은 wg0과 다른 인터페이스이므로 일치로 보면 안 됩니다.
	fake := &fakeWG{interfaces: "wg01\n"}
	useFakeWG(t, fake, testPeers()...)

	if err := RemovePeer("alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := AddPeer("carol", testPublicKey(3)); err != nil {
		t.Fatal(err)
	}
	if len(fake.sets) != 0 {
		t.Fatalf("must not change an interface that is down: %q", fake.sets)
	}
	if got := peerNames(t); !reflect.DeepEqual(got, []string{"bob", "carol"}) {
		t.Fatalf("unexpected saved peers: %v", got)
	}
}

func TestLiveFailureLeavesSavedPeersUnchanged(t *testing.T) {
	for name, fake := range map[string]*fakeWG{
		"set fails":  {interfaces: "wg0", setErr: errors.New("boom")},
		"show fails": {showErr: errors.New("boom")},
	} {
		t.Run(name, func(t *testing.T) {
			useFakeWG(t, fake, testPeers()...)
			if err := RemovePeer("alice"); !errors.Is(err, ErrLiveApply) {
				t.Fatalf("remove: expected ErrLiveApply, got %v", err)
			}
			if _, err := AddPeer("carol", testPublicKey(3)); !errors.Is(err, ErrLiveApply) {
				t.Fatalf("add: expected ErrLiveApply, got %v", err)
			}
			if got := peerNames(t); !reflect.DeepEqual(got, []string{"alice", "bob"}) {
				t.Fatalf("saved peers changed: %v", got)
			}
		})
	}
}

func TestAddPeerUndoesLiveChangeWhenSaveFails(t *testing.T) {
	fake := &fakeWG{interfaces: "wg0"}
	path := filepath.Join(useFakeWG(t, fake), "state.json")
	// 인터페이스 반영 직후 상태 파일 자리를 디렉토리로 바꿔 저장을 실패시킵니다.
	fake.onSet = func() {
		fake.onSet = nil
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := AddPeer("carol", testPublicKey(3)); err == nil {
		t.Fatal("expected a save error")
	}
	if len(fake.sets) != 2 || fake.sets[1] != "set wg0 peer "+testPublicKey(3)+" remove" {
		t.Fatalf("unsaved peer was left on the interface: %q", fake.sets)
	}
}

func TestRemovePeerReportsUnknownPeer(t *testing.T) {
	fake := &fakeWG{interfaces: "wg0"}
	useFakeWG(t, fake, testPeers()...)
	if err := RemovePeer("nobody"); !errors.Is(err, ErrPeerNotFound) {
		t.Fatalf("expected ErrPeerNotFound, got %v", err)
	}
	if len(fake.sets) != 0 {
		t.Fatalf("unexpected wg calls: %q", fake.sets)
	}
}
