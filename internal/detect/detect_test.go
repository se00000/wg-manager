package detect

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/se00000/wg-manager/internal/gateway"
	"github.com/se00000/wg-manager/internal/wireguard"
)

var start = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

const mb = bytesPerMB

func rules(alerts []Alert) []string {
	names := []string{}
	for _, alert := range alerts {
		names = append(names, alert.Rule)
	}
	return names
}

func expectRules(t *testing.T, step string, alerts []Alert, want ...string) {
	t.Helper()
	if got := rules(alerts); !reflect.DeepEqual(got, append([]string{}, want...)) {
		t.Fatalf("%s: alerts = %v, want %v", step, got, want)
	}
}

func TestParseDump(t *testing.T) {
	dump := "SECRET_PRIVATE\tserver-pub\t51820\toff\n" +
		"alice-pub\tSECRET_PSK\t203.0.113.5:4000\t10.0.0.2/32\t1767225600\t100\t200\t25\n" +
		"bob-pub\t(none)\t(none)\t10.0.0.3/32\t0\t0\t0\toff\n" +
		"carol-pub\t(none)\t[2001:db8::1]:4000\t10.0.0.4/32\t0\t0\t0\toff\n"
	got, err := ParseDump(dump)
	if err != nil {
		t.Fatal(err)
	}
	want := []Sample{
		{PublicKey: "alice-pub", Endpoint: netip.MustParseAddr("203.0.113.5"), Handshake: start, Received: 100, Sent: 200},
		{PublicKey: "bob-pub"},
		{PublicKey: "carol-pub", Endpoint: netip.MustParseAddr("2001:db8::1")},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("samples = %#v", got)
	}
}

func TestParseDumpErrorsDoNotLeakSecrets(t *testing.T) {
	header := "SECRET_PRIVATE\tpub\t51820\toff\n"
	for _, dump := range []string{
		"",
		"SECRET_PRIVATE",
		header + "pub\tSECRET_PSK\t(none)",
		header + "pub\tSECRET_PSK\tSECRET\tips\t0\t0\t0\toff",
		header + "pub\tSECRET_PSK\t(none)\tips\tSECRET\t0\t0\toff",
		header + "pub\tSECRET_PSK\t(none)\tips\t0\tSECRET\t0\toff",
		header + "pub\tSECRET_PSK\t(none)\tips\t0\t0\t-1\toff",
	} {
		_, err := ParseDump(dump)
		if err == nil {
			t.Fatalf("expected an error for %q", dump)
		}
		if strings.Contains(err.Error(), "SECRET") {
			t.Fatalf("error leaked a secret: %v", err)
		}
	}
}

func TestTrafficSpike(t *testing.T) {
	d := NewDetector(DefaultConfig(), nil)
	at := func(minutes float64, received, sent uint64) []Alert {
		return d.Observe(start.Add(time.Duration(minutes*float64(time.Minute))),
			[]Sample{{PublicKey: "a", Received: received, Sent: sent}})
	}
	// 탐지 시작 전에 쌓인 누적량은 최근 트래픽이 아닙니다.
	expectRules(t, "first sample", at(0, 9000*mb, 0))
	expectRules(t, "exactly at limit", at(1, 9200*mb, 300*mb))
	expectRules(t, "over limit", at(2, 9200*mb, 301*mb), RuleTrafficSpike)
	expectRules(t, "cooldown", at(3, 9900*mb, 301*mb))
	expectRules(t, "still high after cooldown", at(3.5, 9900*mb, 301*mb))
}

func TestTrafficThatIsNotASpike(t *testing.T) {
	d := NewDetector(DefaultConfig(), nil)
	at := func(minutes int, received uint64) []Alert {
		return d.Observe(start.Add(time.Duration(minutes)*time.Minute), []Sample{{PublicKey: "a", Received: received}})
	}
	total := uint64(0)
	for minute := 0; minute < 30; minute++ { // 5분에 450MB인 꾸준한 사용
		expectRules(t, "steady", at(minute, total))
		total += 90 * mb
	}
	expectRules(t, "counter reset", at(30, 0))
	expectRules(t, "after reset", at(31, 40*mb))
	expectRules(t, "collection gap", at(60, 5000*mb))
}

func TestAlertRepeatsAfterCooldown(t *testing.T) {
	config := DefaultConfig()
	config.Cooldown = 2 * time.Minute
	d := NewDetector(config, nil)
	count := 0
	for minute := 0; minute <= 5; minute++ {
		count += len(d.Observe(start.Add(time.Duration(minute)*time.Minute),
			[]Sample{{PublicKey: "a", Received: uint64(minute) * 600 * mb}}))
	}
	if count != 3 { // 1, 3, 5분
		t.Fatalf("alerts = %d, want 3", count)
	}
}

func TestEndpointFlap(t *testing.T) {
	home, mobile := netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("198.51.100.1")
	run := func(gap time.Duration, endpoints ...netip.Addr) []Alert {
		d := NewDetector(DefaultConfig(), nil)
		var alerts []Alert
		for i, endpoint := range endpoints {
			alerts = append(alerts, d.Observe(start.Add(time.Duration(i)*gap),
				[]Sample{{PublicKey: "a", Endpoint: endpoint}})...)
		}
		return alerts
	}
	expectRules(t, "wifi to mobile and back", run(time.Minute, home, mobile, home, home))
	expectRules(t, "two devices", run(time.Minute, home, mobile, home, mobile), RuleEndpointFlap)
	expectRules(t, "slow roaming", run(6*time.Minute, home, mobile, home, mobile, home))
	expectRules(t, "unknown endpoint is not a change", run(time.Minute, home, netip.Addr{}, home, netip.Addr{}, home))
}

func TestDormantPeer(t *testing.T) {
	day := 24 * time.Hour
	d := NewDetector(DefaultConfig(), map[string]time.Time{"a": start, "b": start})
	see := func(a, b time.Time) []Alert {
		return d.Observe(start.Add(9*day), []Sample{
			{PublicKey: "a", Handshake: a}, {PublicKey: "b", Handshake: b}, {PublicKey: "new", Handshake: start.Add(8 * day)},
		})
	}
	expectRules(t, "interface restart clears handshakes", see(time.Time{}, time.Time{}))
	expectRules(t, "a after 8 days, b after exactly 7", see(start.Add(8*day), start.Add(7*day)), RuleDormantPeer)
	expectRules(t, "a keeps using it", see(start.Add(8*day+time.Minute), start.Add(7*day)))
}

func TestRemovedPeerIsForgotten(t *testing.T) {
	d := NewDetector(DefaultConfig(), map[string]time.Time{"a": start})
	d.Observe(start, []Sample{{PublicKey: "a"}})
	d.Observe(start, nil)
	if len(d.peers) != 0 || len(d.handshakes) != 0 {
		t.Fatalf("history remained: %v %v", d.peers, d.handshakes)
	}
}

func TestMonitorSavesAlertsAndResumesAfterRestart(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("WG_STATE_DIR", dir)
	if err := wireguard.SaveState(&wireguard.ServerState{
		PrivateKey: "x", Peers: []wireguard.PeerState{{Name: "alice", PublicKey: "alice-pub"}},
	}); err != nil {
		t.Fatal(err)
	}
	const header = "SECRET_PRIVATE\tpub\t51820\toff\n"
	dump := header + "alice-pub\tSECRET_PSK\t(none)\t10.0.0.2/32\t1767225600\t0\t0\toff\n"
	var dumpErr error
	poll := func() {
		t.Helper()
		monitor, err := NewMonitor(DefaultConfig(), func(context.Context) (string, error) { return dump, dumpErr })
		if err != nil {
			t.Fatal(err)
		}
		if err := monitor.poll(context.Background(), start.Add(30*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	poll()
	dumpErr = gateway.ErrInterfaceDown // 내려가 있어도 기록은 유지되어야 합니다.
	poll()
	dumpErr = nil
	dump = strings.Replace(dump, "1767225600", "1769000000", 1) // 약 20일 뒤
	poll()

	alerts, err := LoadAlerts()
	if err != nil {
		t.Fatal(err)
	}
	expectRules(t, "after restart", alerts, RuleDormantPeer)
	if alerts[0].Peer != "alice" {
		t.Fatalf("peer name = %q", alerts[0].Peer)
	}
	data, err := os.ReadFile(filepath.Join(dir, "detect.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "SECRET") {
		t.Fatalf("secret was saved: %s", data)
	}
}

func TestSaveKeepsNewestAlerts(t *testing.T) {
	t.Setenv("WG_STATE_DIR", t.TempDir())
	stored := &storedData{Alerts: make([]Alert, maxAlerts+5)}
	stored.Alerts[maxAlerts+4].Rule = "newest"
	if err := stored.save(); err != nil {
		t.Fatal(err)
	}
	alerts, err := LoadAlerts()
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != maxAlerts || alerts[0].Rule != "newest" {
		t.Fatalf("got %d alerts, first = %q", len(alerts), alerts[0].Rule)
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("WG_DETECT_INTERVAL", "2s")
	t.Setenv("WG_DETECT_TRAFFIC_MB", "5")
	config, err := ConfigFromEnv()
	if err != nil || config.Interval != 2*time.Second || config.TrafficBytes != 5*mb {
		t.Fatalf("config = %+v, %v", config, err)
	}
	for name, value := range map[string]string{"WG_DETECT_INTERVAL": "10m", "WG_DETECT_TRAFFIC_MB": "0"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, value)
			if _, err := ConfigFromEnv(); err == nil {
				t.Fatal("invalid value must be rejected")
			}
		})
	}
}
