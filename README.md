# SpectraCore: Real-Time Hotspot & Network Control Plane (Windows 10/11, Linux, macOS)

## Quick Start
```powershell
pip install -r requirements.txt
python spectracore_agent.py                     # Observe-only mode (reads real ARP/neighbour table, ping, and interface counters)
python spectracore_agent.py --dry-run           # Windows Hotspot: inspects real packets and logs policy matches without dropping (Run as Administrator)
python spectracore_agent.py --enforce           # Windows Hotspot: enforces real packet drops, speed caps, quotas, and DNS/SNI blocks (Run as Administrator)
```

Open `index.html` in your browser. It automatically connects to `ws://localhost:8080` (or click the connection status badge at the top right to configure a custom WebSocket URL).

## Device Registry & Access Control
- **Register**: Assigns an alias, group, medium policy, and VLAN to a real MAC address in `spectracore_state.json`.
- **Block unregistered: ON**: Turns the registry into an allowlist—only registered or manually authorized devices receive internet access through the hotspot; all other clients are quarantined.
- **Authorize / Quarantine / Block**: Immediately updates packet forwarding rules in `enforcer.py` when running with `--enforce`.

## Real-Time Enforcement Capabilities (Windows Hotspot)
| Dashboard Control | Real-Time Effect (`--enforce`) |
|---|---|
| Block / Quarantine | Drops all packets for the client IP/MAC while keeping Wi-Fi association active |
| Traffic > Down / Up (Mbps) | Token-bucket rate policing per device or user group |
| Traffic > Quota (GB) | Tracks cumulative bidirectional bytes per MAC (resets daily at 00:00) |
| Moderation > Categories & Domains | Blocks or throttles matching domains via UDP DNS queries (port 53) and TCP TLS SNI (ports 443/8443), plus blocks DoH/DoT bypasses |
| Block unregistered | Drops packets from any hotspot client not in the registered/authorized list |

## CLI Options
- `--host` (default `127.0.0.1`), `--port` (default `8080`), `--interval` (default `2.0` seconds)
- `--hotspot-subnet` (default `192.168.137.0/24`)
- `--hotspot-only` (filter device list strictly to the hotspot subnet)
- `--throttle-mbps` (default `3.0` Mbps for `THROTTLED` categories)
- `--token` / `SPECTRACORE_TOKEN` & `--allow-origin` for WebSocket authentication
