# wg-manager

A WireGuard VPN management tool written in Go, providing both a CLI and a REST API server for managing WireGuard interfaces and peers.

## Features

- **CLI Tool** — Manage WireGuard interfaces and peers from the command line
- **REST API** — HTTP API server for programmatic control
- **API Key Authentication** — Secure API access via `X-API-Key` header
- **Persistent State** — Peer configurations are saved and restored across restarts

## Project Structure

```
wg-manager/
├── cmd/
│   ├── wg-manager/     # CLI tool
│   │   └── main.go
│   └── api/            # REST API server
│       └── main.go
└── internal/
    └── wireguard/
        ├── keys.go      # WireGuard key pair generation
        ├── config.go    # Config file generation
        ├── interface.go # Interface up/down control
        └── store.go     # JSON state persistence
```

## Prerequisites

- Go 1.21+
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

# Add a peer
sudo ./wg-manager add-peer <name>

# Remove a peer
sudo ./wg-manager remove-peer <name>

# List all peers
sudo ./wg-manager list-peers

# Show client config for a peer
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

### Examples

```bash
# Bring up the interface
curl -X POST -H "X-API-Key: your-secret-key" http://localhost:8080/api/up

# Add a peer
curl -X POST -H "X-API-Key: your-secret-key" \
  -H "Content-Type: application/json" \
  -d '{"name": "client1"}' \
  http://localhost:8080/api/peers

# Get client config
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

## Tech Stack

- **Language**: Go
- **Networking**: WireGuard (`wg`, `wg-quick`)
- **API**: Go standard library (`net/http`)
- **State**: JSON file persistence

## License

MIT
