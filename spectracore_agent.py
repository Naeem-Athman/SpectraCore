"""SpectraCore agent: real-time network observer & Windows hotspot enforcer over WebSocket.

Observes ARP/neighbour table, ping, interface counters, and local Wi-Fi link, and enforces
real network policies on Windows Mobile Hotspot via WinDivert (--enforce / --dry-run).
"""
import argparse, asyncio, ipaddress, json, os, platform, re, socket, subprocess, threading, time
import websockets

SYS = platform.system().lower()
HERE = os.path.dirname(os.path.abspath(__file__))
STATE_FILE = os.path.join(HERE, "spectracore_state.json")
CONF_FILE = os.path.join(HERE, "spectracore_config.json")
LF, RF, UN = "LiFi Optical", "Legacy RF", "Unclassified"
MAC_RE = re.compile(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$")
DOM_RE = re.compile(r"^([a-z0-9-]+\.)+[a-z]{2,}$")
ORIGIN_RE = re.compile(r"^(null|https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?)$")
TRUST = {"Authorized", "Quarantined", "Blocked"}

# ---------- config / state ----------
CONF = {"lifi_interfaces": [], "lifi_subnets": [], "lifi_macs": [], "rf_macs": [],
        "lifi_oui": [], "rf_subnets": [], "default_medium": UN}
STATE = {"trust": {}, "registered": {}, "blacklist": [], "whitelist": [], "categories": {}, "profiles": {}, "usage": {"day": "", "bytes": {}}, "settings": {"allowlist": False}}
ENF = None            # Enforcer instance when --enforce/--dry-run is used (Windows hotspot)
HOTSPOT_NET = None    # e.g. "192.168.137.0/24"
LAST_DEVICES = []
HOTSPOT_ONLY = False
HOST_MAC = "00:00:00:00:00:01"
ALLOW = lambda: bool(STATE["settings"].get("allowlist"))

def load_json(path, into):
    try:
        with open(path, encoding="utf-8") as f:
            into.update(json.load(f))
    except FileNotFoundError:
        pass
    except Exception as e:
        print(f"[Warn] {path}: {e}")

def save_state():
    try:
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump(STATE, f, indent=1)
    except Exception as e:
        print(f"[Warn] cannot save state: {e}")

# ---------- helpers ----------
def run(cmd, timeout=4):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""

def local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

def default_gateway():
    """Real default gateway from the routing table."""
    if SYS == "linux":
        m = re.search(r"default via (\S+)", run(["ip", "route", "show", "default"]))
    elif SYS == "darwin":
        m = re.search(r"gateway:\s*(\S+)", run(["route", "-n", "get", "default"]))
    else:
        m = re.search(r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", run(["route", "print", "0.0.0.0"]))
    if m:
        return m.group(1)
    parts = local_ip().split(".")
    return ".".join(parts[:3] + ["1"])

def ping_ms(ip):
    flag = "-n" if SYS == "windows" else "-c"
    wait = ["-w", "1000"] if SYS == "windows" else (["-W", "1000"] if SYS == "darwin" else ["-W", "1"])
    out = run(["ping", flag, "1", *wait, ip], timeout=3)
    m = re.search(r"time[=<]\s*([\d.]+)\s*ms", out, re.I)
    return round(float(m.group(1)), 1) if m else None

# ---------- interfaces: type, counters ----------
def is_lifi_iface(name):
    return any(p.lower() in name.lower() for p in CONF["lifi_interfaces"])

_if_cache = (0.0, {})

def interfaces(max_age=0):
    global _if_cache
    if max_age and time.time() - _if_cache[0] < max_age:
        return _if_cache[1]
    _if_cache = (time.time(), _interfaces())
    return _if_cache[1]

def _interfaces():
    """Return {name: {"kind": "rf"|"lifi"|"wired", "rx": bytes, "tx": bytes}} (Linux/macOS/Windows)."""
    res = {}
    if SYS == "linux":
        try:
            with open("/proc/net/dev", encoding="utf-8") as f:
                for line in f.readlines()[2:]:
                    name, data = line.split(":", 1)
                    name, p = name.strip(), data.split()
                    if name == "lo":
                        continue
                    wl = os.path.isdir(f"/sys/class/net/{name}/wireless")
                    res[name] = {"kind": "lifi" if is_lifi_iface(name) else ("rf" if wl else "wired"),
                                 "rx": int(p[0]), "tx": int(p[8])}
        except Exception:
            pass
    elif SYS == "darwin":
        wifi = set(re.findall(r"Wi-Fi\nDevice:\s*(\S+)", run(["networksetup", "-listallhardwareports"])))
        for line in run(["netstat", "-ib"]).splitlines()[1:]:
            p = line.split()
            if len(p) >= 10 and p[2].startswith("<Link#") and not p[0].startswith("lo"):
                kind = "lifi" if is_lifi_iface(p[0]) else ("rf" if p[0] in wifi else "wired")
                res[p[0]] = {"kind": kind, "rx": int(p[6]), "tx": int(p[9])}
    elif SYS == "windows":
        ps = ("Get-NetAdapter | ForEach-Object { $s = $_ | Get-NetAdapterStatistics; "
              "[pscustomobject]@{N=$_.Name;M=[string]$_.PhysicalMediaType;U=($_.Status -eq 'Up');"
              "R=$s.ReceivedBytes;T=$s.SentBytes} } | ConvertTo-Json -Compress")
        try:
            rows = json.loads(run(["powershell", "-NoProfile", "-Command", ps], timeout=8) or "[]")
            for r in rows if isinstance(rows, list) else [rows]:
                if r.get("U"):
                    kind = "lifi" if is_lifi_iface(r["N"]) else ("rf" if "802.11" in r["M"] else "wired")
                    res[r["N"]] = {"kind": kind, "rx": int(r["R"] or 0), "tx": int(r["T"] or 0)}
        except Exception:
            pass
    return res

# ---------- real RF data ----------
def wifi_stations():
    """MACs associated to a local Wi-Fi AP interface (Linux host acting as AP / OpenWrt). Definitive RF."""
    macs = set()
    if SYS == "linux":
        for name, i in interfaces().items():
            if i["kind"] == "rf":
                macs |= {m.upper() for m in re.findall(r"^Station\s+(\S+)", run(["iw", "dev", name, "station", "dump"]), re.M)}
    return macs

def own_wifi_link():
    """Real link data of THIS host's Wi-Fi: ssid, band, channel, rssi. None if not on Wi-Fi."""
    ssid = band = ch = rssi = None
    if SYS == "linux":
        for name, i in interfaces().items():
            if i["kind"] != "rf":
                continue
            out = run(["iw", "dev", name, "link"])
            f = re.search(r"freq:\s*(\d+)", out)
            if not f:
                continue
            freq = int(f.group(1))
            ssid = (re.search(r"SSID:\s*(.+)", out) or [None, name])[1].strip()
            s = re.search(r"signal:\s*(-?\d+)", out)
            rssi = int(s.group(1)) if s else None
            band = "2.4 GHz" if freq < 3000 else ("5 GHz" if freq < 5925 else "6 GHz")
            ch = (freq - 2407) // 5 if freq < 3000 else (freq - 5000) // 5
            break
    elif SYS == "windows":
        out = run(["netsh", "wlan", "show", "interfaces"])
        g = lambda k: (re.search(rf"^\s*{k}\s*:\s*(.+)$", out, re.M | re.I) or [None, None])[1]
        if g("State") and g("State").strip().lower() == "connected":
            ssid, ch = g("SSID"), g("Channel")
            ch = int(ch) if ch and ch.strip().isdigit() else None
            b = g("Band")
            band = b.strip() if b else ("2.4 GHz" if ch and ch <= 14 else "5 GHz")
            sig = g("Signal")
            rssi = int(sig.strip().rstrip("%")) // 2 - 100 if sig else None
    if ssid is None:
        return None
    return {"ssid": ssid.strip(), "band": band, "ch": ch, "rssi": rssi}

# ---------- device discovery + medium classification ----------
_dns_cache = {}

def hostname(ip):
    hit = _dns_cache.get(ip)
    if hit and time.time() - hit[1] < 600:
        return hit[0]
    _dns_cache[ip] = (None, time.time())      # placeholder; real answer arrives from a background thread
    def work():
        try:
            n = socket.gethostbyaddr(ip)[0].split(".")[0]
        except Exception:
            n = None
        _dns_cache[ip] = (n, time.time())
    threading.Thread(target=work, daemon=True).start()
    return None

def neighbours():
    """[(ip, MAC, via_interface or None)] from the OS neighbour table."""
    rows = []
    if SYS == "linux":
        for ln in run(["ip", "neigh", "show"]).splitlines():
            m = re.match(r"(\d+(?:\.\d+){3}) dev (\S+) lladdr (\S+).*?(\w+)$", ln)
            if m and m.group(4) not in ("FAILED", "INCOMPLETE"):
                rows.append((m.group(1), m.group(3).upper(), m.group(2)))
    else:
        pat = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\)?\s+(?:at\s+)?([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})")
        for ip, mac in pat.findall(run(["arp", "-a"])):
            rows.append((ip, ":".join(x.zfill(2) for x in re.split("[:-]", mac)).upper(), None))
    return rows

def in_nets(ip, nets):
    try:
        return any(ipaddress.ip_address(ip) in ipaddress.ip_network(n, strict=False) for n in nets)
    except ValueError:
        return False

def classify(mac, ip, via, stations, ifaces):
    """Return (medium, source). Order: manual > Wi-Fi station table > OUI > subnet > interface type > default."""
    if mac in CONF["lifi_macs"]: return LF, "manual"
    if mac in CONF["rf_macs"]: return RF, "manual"
    if mac in stations: return RF, "wifi-station"
    if HOTSPOT_NET and in_nets(ip, [HOTSPOT_NET]) and not ip.endswith(".1"): return RF, "hotspot"
    if any(mac.startswith(o.upper()) for o in CONF["lifi_oui"]): return LF, "oui"
    if in_nets(ip, CONF["lifi_subnets"]): return LF, "subnet"
    if in_nets(ip, CONF["rf_subnets"]): return RF, "subnet"
    kind = ifaces.get(via, {}).get("kind") if via else None
    if kind == "lifi": return LF, "interface"
    if kind == "rf": return RF, "interface"
    return CONF["default_medium"], "default"

AP_FOR = {LF: "L1", RF: "R1", UN: "U1"}
VLAN_FOR = {LF: 10, RF: 30, UN: 10}

def build_devices(me_ip, gw_ip):
    ifaces, stations = interfaces(30 if ENF else 0), wifi_stations()
    devs, seen = [], set()

    def add(name, mac, ip, med, src, extra=None):
        d = {"name": name, "mac": mac, "ip": ip, "med": med, "medSrc": src, "vlan": VLAN_FOR[med],
             "trust": STATE["trust"].get(mac, "Authorized"),
             "pol": "LiFi Priority" if med == LF else "RF Fallback Allowed",
             "grp": "Staff" if med != RF else "Guests", "ap": AP_FOR[med], "ho": 0}
        d.update(extra or {})
        reg = STATE["registered"].get(mac)
        d["registered"] = None if mac == HOST_MAC else reg is not None
        if reg:
            d.update({k: reg[k] for k in ("name", "pol", "grp", "vlan") if reg.get(k) is not None})
        elif ALLOW() and mac != HOST_MAC and mac not in STATE["trust"]:
            d["trust"] = "Quarantined"
        devs.append(d)
        seen.add(mac)

    kinds = {i["kind"] for i in ifaces.values()}
    med = LF if "lifi" in kinds else (RF if "rf" in kinds and "wired" not in kinds else UN)
    add(f"{platform.node() or 'Control-Host'} (This PC)", HOST_MAC, me_ip, med, "interface")

    for ip, mac, via in neighbours():
        if HOTSPOT_ONLY and not in_nets(ip, [HOTSPOT_NET]):
            continue
        if mac in seen or mac == "FF:FF:FF:FF:FF:FF" or mac.startswith(("01:00:5E", "33:33")):
            continue
        name = "Main-Router-Gateway" if ip == gw_ip else (hostname(ip) or f"LAN-Client-{ip.split('.')[-1]}")
        m, src = classify(mac, ip, via, stations, ifaces)
        add(name, mac, ip, m, src)

    for mac, r in STATE["registered"].items():
        if mac not in seen:
            add(r.get("name", mac), mac, r.get("ip", "-"), r.get("med", UN), "manual",
                {"pol": r.get("pol", "RF Fallback Allowed"), "grp": r.get("grp", "Staff"), "vlan": r.get("vlan", 10), "ap": r.get("ap", "U1")})
    return devs, ifaces

# ---------- telemetry loop ----------
CLIENTS = set()
LAST = {"t": time.time(), "bytes": {}}

def throughput(ifaces):
    now, dt = time.time(), max(0.1, time.time() - LAST["t"])
    out = {"lifi": 0.0, "rf": 0.0, "wired": 0.0}
    for n, i in ifaces.items():
        p = LAST["bytes"].get(n)
        if p:
            out[i["kind"]] += max(0, (i["rx"] - p[0]) + (i["tx"] - p[1])) * 8 / dt / 1e9  # Gbps
    LAST["t"], LAST["bytes"] = now, {n: (i["rx"], i["tx"]) for n, i in ifaces.items()}
    return out

def today():
    return time.strftime("%Y-%m-%d")

def build_policy(devs):
    """Turn dashboard settings + currently connected hotspot clients into rules for the enforcer."""
    clients = {}
    for d in devs:
        try:
            if ipaddress.ip_address(d["ip"]) not in ENF.net or d["ip"].endswith(".1"):
                continue
        except ValueError:
            continue
        p = STATE["profiles"].get(d["mac"]) or STATE["profiles"].get(d["grp"]) or {}
        clients[d["ip"]] = {"key": d["mac"], "blocked": d["trust"] in ("Blocked", "Quarantined"),
                            "dl": p.get("dl") or None, "ul": p.get("ul") or None,
                            "quota": int(p["quota"] * 1e9) if p.get("quota") else None}
    domains = {}
    for c in STATE["categories"].values():
        if isinstance(c, dict) and c.get("enabled"):
            for dom in c.get("domains", []):
                domains[dom] = (c.get("action", "BLOCKED"), c.get("name", "Category"))
    for dom in STATE["blacklist"]:
        domains[dom] = ("BLOCKED", "Custom blacklist")
    return {"clients": clients, "domains": domains, "allow": set(STATE["whitelist"]), "quic_block": bool(domains)}

def refresh_policy():
    if ENF:
        ENF.set_policy(build_policy(LAST_DEVICES))

_rate_t, _save_t = time.time(), 0.0

def collect(me_ip, gw_ip):
    global LAST_DEVICES, _rate_t, _save_t
    devices, ifaces = build_devices(me_ip, gw_ip)
    LAST_DEVICES = devices
    tp = throughput(ifaces)
    lat, link = ping_ms(gw_ip), own_wifi_link()
    rf_nodes = []
    if link:
        wall = {"2.4 GHz": "Good", "5 GHz": "Moderate", "6 GHz": "Limited"}.get(link["band"], "Unknown")
        rf_nodes.append({"id": f"RF-{link['ssid']}", "b": link["band"], "ch": link["ch"], "cg": None,
                         "rs": link["rssi"], "w": wall, "lat": lat})
    payload = {"type": "TELEMETRY", "devices": devices, "allowlist": ALLOW(), "blocked": 0, "rfNodes": rf_nodes, "lifiNodes": [], "gwLatency": lat}
    if ENF:
        now = time.time()
        if STATE["usage"].get("day") != today():
            ENF.usage.clear(); STATE["usage"] = {"day": today(), "bytes": {}}
        refresh_policy()
        rates, _rate_t = ENF.take_rates(max(0.5, now - _rate_t)), now
        total, usage, gmax = 0.0, {}, {}
        for d in devices:
            dl, ul = rates.get(d["mac"], rates.get(d["ip"], (0.0, 0.0)))
            d["dlMbps"], d["ulMbps"] = round(dl, 2), round(ul, 2)
            total += dl + ul
            gb = ENF.usage.get(d["mac"], 0) / 1e9
            usage[d["mac"]] = round(gb, 3)
            gmax[d["grp"]] = max(gmax.get(d["grp"], 0), gb)
        usage.update({k: round(v, 3) for k, v in gmax.items()})
        tp = {"lifi": 0.0, "rf": total / 1000, "wired": 0.0}
        payload.update(usage=usage, enforcing=not ENF.dry, blocked=ENF.domain_blocks)
        if now - _save_t > 30:
            STATE["usage"]["bytes"] = dict(ENF.usage); save_state(); _save_t = now
    payload["throughput"] = {"l": round(tp["lifi"], 4), "r": round(tp["rf"], 4), "w": round(tp["wired"], 4)}
    return payload

async def producer(interval):
    me_ip, gw_ip = local_ip(), default_gateway()
    while True:
        if CLIENTS:
            try:
                websockets.broadcast(CLIENTS, json.dumps(await asyncio.to_thread(collect, me_ip, gw_ip)))
                while ENF and ENF.events:
                    websockets.broadcast(CLIENTS, json.dumps({"type": "AUDIT_LOG", "entry": ENF.events.popleft()}))
            except Exception as e:
                print(f"[Warn] collect failed: {e}")
        await asyncio.sleep(interval)

# ---------- commands ----------
ENFORCED = {"SET_ALLOWLIST", "REGISTER_DEVICE", "UNREGISTER_DEVICE", "SET_TRUST", "ADD_DOMAIN", "REMOVE_DOMAIN", "SET_BANDWIDTH", "SET_CATEGORY", "SYNC_POLICY"}

def num(v):
    try:
        return max(0.0, float(v))
    except (TypeError, ValueError):
        return None

def clean_domains(lst):
    return sorted({str(d).lower() for d in (lst or []) if DOM_RE.match(str(d).lower())})

def apply_command(cmd):
    """Returns (ok, enforced, note)."""
    a = cmd.get("action")
    if a == "SET_TRUST":
        mac, st = str(cmd.get("mac", "")).upper(), cmd.get("status")
        if not MAC_RE.match(mac) or st not in TRUST:
            return False, False, "invalid mac/status"
        STATE["trust"][mac] = st
    elif a in ("ADD_DOMAIN", "REMOVE_DOMAIN"):
        dom, lst = str(cmd.get("domain", "")).lower(), cmd.get("list")
        if not DOM_RE.match(dom) or lst not in ("blacklist", "whitelist"):
            return False, False, "invalid domain/list"
        if a == "ADD_DOMAIN" and dom not in STATE[lst]:
            STATE[lst].append(dom)
        elif a == "REMOVE_DOMAIN" and dom in STATE[lst]:
            STATE[lst].remove(dom)
    elif a == "REGISTER_DEVICE":
        d = cmd.get("device") or {}
        mac = str(d.get("mac", "")).upper()
        if not MAC_RE.match(mac):
            return False, False, "invalid mac"
        STATE["registered"][mac] = {k: d.get(k) for k in ("name", "med", "pol", "grp", "vlan") if d.get(k) is not None}
        STATE["trust"][mac] = "Authorized"
    elif a == "UNREGISTER_DEVICE":
        mac = str(cmd.get("mac", "")).upper()
        STATE["registered"].pop(mac, None); STATE["trust"].pop(mac, None)
    elif a == "SET_ALLOWLIST":
        STATE["settings"]["allowlist"] = bool(cmd.get("enabled"))
    elif a == "SET_CATEGORY":
        cat = STATE["categories"].get(str(cmd.get("category")))
        cat = cat if isinstance(cat, dict) else {}
        cat.update(enabled=bool(cmd.get("enabled")), name=cmd.get("name", cat.get("name", "Category")),
                   action=cmd.get("act", cat.get("action", "BLOCKED")), domains=clean_domains(cmd.get("domains", cat.get("domains", []))))
        STATE["categories"][str(cmd.get("category"))] = cat
    elif a == "SET_BANDWIDTH":
        STATE["profiles"][str(cmd.get("target"))] = {"dl": num(cmd.get("dl")), "ul": num(cmd.get("ul")), "quota": num(cmd.get("quota"))}
    elif a == "SYNC_POLICY":
        for k, p in (cmd.get("profiles") or {}).items():
            STATE["profiles"][str(k)] = {"dl": num(p.get("dl")), "ul": num(p.get("ul")), "quota": num(p.get("q", p.get("quota")))}
        for k, c in (cmd.get("categories") or {}).items():
            STATE["categories"][str(k)] = {"enabled": bool(c.get("on")), "name": c.get("n", k), "action": c.get("a", "BLOCKED"), "domains": clean_domains(c.get("d", []))}
        if "allowlist" in cmd:
            STATE["settings"]["allowlist"] = bool(cmd["allowlist"])
        STATE["blacklist"] = clean_domains(cmd.get("black", []))
        STATE["whitelist"] = clean_domains(cmd.get("white", []))
    elif a in ("SET_STEERING", "HANDOVER"):
        pass  # recorded in audit log; no physical LiFi hardware handover on standard RF hotspot
    else:
        return False, False, "unknown action"
    save_state()
    refresh_policy()
    enforced = ENF is not None and not ENF.dry and a in ENFORCED
    return True, enforced, "applied" if enforced else "recorded; not enforced (run with --enforce on the hotspot laptop)"

async def handler(ws, allowed_origin, token):
    req = getattr(ws, "request", None)
    headers = req.headers if req is not None else ws.request_headers
    path = req.path if req is not None else ws.path
    origin = headers.get("Origin")
    if origin is not None and not (ORIGIN_RE.match(origin) or origin in allowed_origin):
        print(f"[!] Rejected origin {origin}")
        return await ws.close(1008, "origin not allowed")
    if token and f"token={token}" not in path:
        return await ws.close(1008, "bad token")
    CLIENTS.add(ws)
    print(f"[+] Dashboard connected: {ws.remote_address}")
    try:
        async for raw in ws:
            try:
                cmd = json.loads(raw)
                ok, enforced, note = apply_command(cmd)
            except Exception:
                ok, enforced, note, cmd = False, False, "bad message", {}
            await ws.send(json.dumps({"type": "ACK", "action": cmd.get("action"), "ok": ok, "enforced": enforced, "note": note}))
    except websockets.exceptions.ConnectionClosed:
        pass
    finally:
        CLIENTS.discard(ws)
        print("[-] Dashboard disconnected")

async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1", help="bind address (use 0.0.0.0 only on a trusted LAN, with --token)")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--interval", type=float, default=2.0)
    ap.add_argument("--token", default=os.environ.get("SPECTRACORE_TOKEN"), help="require ws://host:port/?token=...")
    ap.add_argument("--allow-origin", action="append", default=[], help="extra allowed browser Origin")
    ap.add_argument("--enforce", action="store_true", help="Windows hotspot: actually block / limit / filter (needs Administrator + pydivert)")
    ap.add_argument("--dry-run", action="store_true", help="like --enforce but forwards everything; shows what WOULD be dropped")
    ap.add_argument("--hotspot-subnet", default="192.168.137.0/24", help="subnet of the hotspot (Windows default 192.168.137.0/24)")
    ap.add_argument("--throttle-mbps", type=float, default=3.0, help="speed for THROTTLED categories")
    ap.add_argument("--hotspot-only", action="store_true", help="list only devices inside the hotspot subnet")
    a = ap.parse_args()
    global ENF, HOTSPOT_NET, HOTSPOT_ONLY
    HOTSPOT_ONLY = a.hotspot_only
    load_json(CONF_FILE, CONF)
    load_json(STATE_FILE, STATE)
    HOTSPOT_NET = a.hotspot_subnet
    if a.enforce or a.dry_run:
        import ctypes
        if SYS != "windows" or not ctypes.windll.shell32.IsUserAnAdmin():
            raise SystemExit("Enforcement needs Windows and a terminal opened with 'Run as administrator'.")
        from enforcer import Enforcer
        ENF = Enforcer(a.hotspot_subnet, dry_run=a.dry_run, throttle_mbps=a.throttle_mbps)
        if STATE["usage"].get("day") == today():
            ENF.usage.update(STATE["usage"]["bytes"])
        threading.Thread(target=ENF.run, daemon=True).start()
        print(f" ENFORCEMENT {'DRY-RUN (nothing is dropped)' if a.dry_run else 'ON'} for {a.hotspot_subnet}")
    print("=" * 52)
    print(" SpectraCore Agent (" + ("enforcing" if a.enforce else "dry-run" if a.dry_run else "observe-only") + ")")
    print(f" Local IP {local_ip()} | Gateway {default_gateway()}")
    print(f" ws://{a.host}:{a.port}  token={'on' if a.token else 'off'}")
    print(f" Config: {'loaded' if os.path.exists(CONF_FILE) else 'none (medium defaults to ' + CONF['default_medium'] + ')'}")
    print("=" * 52)
    async with websockets.serve(lambda ws: handler(ws, a.allow_origin, a.token), a.host, a.port):
        await producer(a.interval)

if __name__ == "__main__":
    asyncio.run(main())
