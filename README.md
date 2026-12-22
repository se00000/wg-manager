# wg-manager

A WireGuard VPN management tool written in Go, providing both a CLI and a REST API server for managing WireGuard interfaces and peers.

## Features

- **CLI Tool** — Manage WireGuard interfaces and peers from the command line
- **REST API** — HTTP API server for programmatic control
- **API Key Authentication** — Secure API access via `X-API-Key` header
- **Persistent State** — Peer configurations are saved and restored across restarts
- **Immediate Peer Changes** — Adding or removing a peer takes effect on the running interface without a restart
- **Anomaly Detection** — Alerts on traffic spikes, suspected key sharing, and dormant peers using metadata only
- **Public-Key Enrollment** — Client private keys never leave the client device

## Project Structure

```
wg-manager/
├── cmd/
│   ├── wg-manager/     # CLI tool
│   │   └── main.go
│   └── api/            # REST API server
│       └── main.go
└── internal/
    ├── detect/        # Peer anomaly detection
    ├── gateway/       # Applies peers and config through wg and wg-quick
    └── wireguard/
        ├── keys.go      # WireGuard key pair generation
        ├── config.go    # Config file generation
        ├── interface.go # Interface up/down control
        ├── peer.go      # Peer validation and IP allocation
        └── store.go     # JSON state persistence
```

## Prerequisites

- Go 1.26.4+
- WireGuard Tools (`wg`, `wg-quick`)

```bash
# Ubuntu / Debian
sudo apt install wireguard-tools
```

## Installation

```bash
git clone https://github.com/se00000/wg-manager.git
cd wg-manager

# Build CLI
go build -o wg-manager ./cmd/wg-manager

# Build API server
go build -o wg-manager-api ./cmd/api
```

## CLI Usage

All CLI commands require `sudo` as they interact with network interfaces.

```bash
# Bring up the WireGuard interface
sudo ./wg-manager up

# Bring down the WireGuard interface
sudo ./wg-manager down

# Show server status
sudo ./wg-manager status

# Generate a key pair on the client device (never share the private key)
./wg-manager generate-key

# Register only the client's public key on the VPN server
sudo ./wg-manager add-peer <name> <client-public-key>

# Remove a peer
sudo ./wg-manager remove-peer <name>

# List all peers
sudo ./wg-manager list-peers

# Show anomaly alerts, newest first
sudo ./wg-manager alerts

# Show a client config template. Replace the PrivateKey placeholder locally.
sudo ./wg-manager client-config <name>
```

## API Usage

### Start the server

```bash
WG_API_KEY=your-secret-key sudo -E ./wg-manager-api
# Server starts at http://localhost:8080
```

### Authentication

All endpoints require the `X-API-Key` header:

```bash
curl -H "X-API-Key: your-secret-key" http://localhost:8080/api/status
```

### Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/status` | Get server status |
| `POST` | `/api/up` | Bring up WireGuard interface |
| `POST` | `/api/down` | Bring down WireGuard interface |
| `GET` | `/api/peers` | List all peers |
| `POST` | `/api/peers` | Add a new peer |
| `DELETE` | `/api/peers/:name` | Remove a peer |
| `GET` | `/api/peers/:name/config` | Get client config file |
| `GET` | `/api/alerts` | List anomaly alerts, newest first |

### Examples

```bash
# Bring up the interface
curl -X POST -H "X-API-Key: your-secret-key" http://localhost:8080/api/up

# Register a public key generated on the client device
curl -X POST -H "X-API-Key: your-secret-key" \
  -H "Content-Type: application/json" \
  -d '{"name": "client1", "public_key": "<client-public-key>"}' \
  http://localhost:8080/api/peers

# Get a config template, then replace the PrivateKey placeholder on the client
curl -H "X-API-Key: your-secret-key" \
  http://localhost:8080/api/peers/client1/config

# Delete a peer
curl -X DELETE -H "X-API-Key: your-secret-key" \
  http://localhost:8080/api/peers/client1
```

## Environment Variables

| Variable | Description |
|----------|-------------|
| `WG_API_KEY` | API key for authentication (required for API server) |
| `WG_ENDPOINT` | Public VPN hostname or IP used in client config templates |
| `WG_DNS` | Client DNS server (default: `1.1.1.1`) |
| `WG_EXTERNAL_NIC` | External network interface; auto-detected when omitted |
| `WG_INTERFACE` | WireGuard interface name (default: `wg0`) |
| `WG_DETECT_INTERVAL` | Detection polling interval, `1s` to `1m` (default: `30s`) |
| `WG_DETECT_TRAFFIC_MB` | Traffic spike threshold per 5 minutes in MB (default: `500`) |
| `WG_STATE_DIR` | State directory override (default: `~/.wg-manager`) |

## Anomaly Detection

The API server polls `wg show` and raises an alert when a peer matches a rule. It
reads metadata only, never packet contents, and does not block peers automatically.

| Rule | Condition | Why |
|------|-----------|-----|
| `traffic-spike` | More than 500 MB in 5 minutes | Possible bulk data transfer |
| `endpoint-flap` | Source IP changes 3 or more times in 10 minutes | The same key may be in use on two devices |
| `dormant-peer` | First handshake after more than 7 quiet days | An old or forgotten key is in use again |

A single IP change, such as moving from Wi-Fi to mobile data, does not raise an alert.
The thresholds are starting points, not measured values. Detection runs only while the
API server is running, and changes between two polls can be missed.

### Reproduce the alerts

The demo creates real WireGuard tunnels in isolated Linux namespaces, so it does not
touch an existing VPN. It lowers the traffic threshold and backdates the last handshake
to trigger the alerts within seconds.

```bash
go build -o wg-manager ./cmd/wg-manager && go build -o wg-manager-api ./cmd/api
sudo ./scripts/detect-demo.sh .
```

## Key Ownership

Client private keys must be generated and retained on each client device. The server
accepts and stores only client public keys. When an older `state.json` is loaded,
the application stops rather than deleting legacy client private keys silently.
After verifying that every client already has its private key, migrate explicitly:

```bash
sudo ./wg-manager migrate-state --drop-client-private-keys
```

This removes only client private keys. The WireGuard server's own private key is
preserved.

The management API listens on `127.0.0.1:8080`. Keep it private or place it behind
an authenticated TLS reverse proxy; do not expose it directly to the internet.

## Tech Stack

- **Language**: Go
- **Networking**: WireGuard (`wg`, `wg-quick`)
- **API**: Go standard library (`net/http`)
- **State**: JSON file persistence

## License

MIT
