"""Windows hotspot enforcement engine (WinDivert, forward layer).

Per hotspot client it can: drop everything (block/quarantine), police speed (Mbps down/up),
stop at a data quota, and block websites by DNS query name and by TLS SNI.
decide() is pure Python on a plain Pkt so it can be tested anywhere; run() needs Windows,
Administrator rights and `pip install pydivert`.
"""
import collections, ipaddress, threading, time
from dataclasses import dataclass

@dataclass
class Pkt:
    src: str; dst: str; proto: str; sport: int; dport: int; payload: bytes; size: int

# DNS-over-HTTPS / DoT hosts: blocked so clients cannot bypass DNS-name rules
DOH_HOSTS = ["dns.google", "cloudflare-dns.com", "one.one.one.one", "dns.quad9.net", "doh.opendns.com", "dns.adguard.com", "mozilla.cloudflare-dns.com"]

def match(name, rules):
    name = name.lower().rstrip(".")
    return next((r for r in rules if name == r or name.endswith("." + r)), None)

def dns_qname(p):
    """Question name of a DNS query payload, or None."""
    try:
        if len(p) < 13 or p[2] & 0x80: return None  # response or too short
        i, labels = 12, []
        while p[i]:
            n = p[i]; labels.append(p[i + 1:i + 1 + n].decode("ascii", "ignore")); i += n + 1
        return ".".join(labels).lower()
    except Exception:
        return None

def tls_sni(b):
    """('found', name) | ('none', None) | ('partial', None). Tolerates a ClientHello cut off mid-way."""
    try:
        if len(b) < 6 or b[0] != 0x16: return ("none", None)
        if b[5] != 0x01: return ("none", None)
        i = 9 + 2 + 32                       # record(5)+hs hdr(4)+version(2)+random(32)
        for width in (1, 2, 1):               # session id, cipher suites, compression
            if i + width > len(b): return ("partial", None)
            i += width + int.from_bytes(b[i:i + width], "big")
        if i + 2 > len(b): return ("partial", None)
        end = min(len(b), i + 2 + int.from_bytes(b[i:i + 2], "big")); i += 2
        while i + 4 <= end:
            et, el = int.from_bytes(b[i:i + 2], "big"), int.from_bytes(b[i + 2:i + 4], "big")
            if et == 0:
                if i + 4 + el > len(b): return ("partial", None)
                n = int.from_bytes(b[i + 7:i + 9], "big")
                return ("found", b[i + 9:i + 9 + n].decode("ascii", "ignore").lower())
            i += 4 + el
        return ("partial", None)
    except Exception:
        return ("none", None)

class Bucket:
    def __init__(self, mbps):
        self.rate = mbps * 125000.0; self.cap = max(self.rate * 0.25, 24000.0)
        self.tok, self.t = self.cap, time.monotonic()
    def take(self, n):
        now = time.monotonic(); self.tok = min(self.cap, self.tok + (now - self.t) * self.rate); self.t = now
        if self.tok >= n: self.tok -= n; return True
        return False

class Enforcer:
    def __init__(self, subnet="192.168.137.0/24", dry_run=False, throttle_mbps=3.0):
        self.net = ipaddress.ip_network(subnet); self.dry = dry_run; self.throttle = throttle_mbps
        self.policy = {"clients": {}, "domains": {}, "allow": set(), "quic_block": False}
        self.lock = threading.Lock()
        self.usage = collections.defaultdict(int)              # key -> bytes (quota accounting, both directions)
        self.rate = collections.defaultdict(lambda: [0, 0])    # key -> [down_bytes, up_bytes] since last read
        self.buckets, self.flows = {}, {}
        self.events = collections.deque(maxlen=200); self.domain_blocks = 0
        self.seen = {"in_subnet": 0, "other": 0}; self.stop = False; self._ctx = None; self.would_drop = 0

    def set_policy(self, pol):
        with self.lock: self.policy = pol
        self.buckets = {k: v for k, v in self.buckets.items() if k in {("c", c, d) for c in pol["clients"] for d in "du"} or k[0] == "f"}

    def take_rates(self, dt):
        with self.lock:
            out = {k: (v[0] * 8 / dt / 1e6, v[1] * 8 / dt / 1e6) for k, v in self.rate.items()}; self.rate.clear()
        return out  # key -> (down_mbps, up_mbps)

    def _event(self, key, dom, rule, act):
        self.domain_blocks += 1
        self.events.append({"t": time.strftime("%H:%M:%S"), "mac": key, "dom": dom, "med": "RF", "rule": rule, "act": act})

    def _bucket(self, key, mbps):
        b = self.buckets.get(key)
        if b is None or abs(b.rate - mbps * 125000.0) > 1: b = self.buckets[key] = Bucket(mbps)
        return b

    def decide(self, p):
        """True = forward, False = drop. Only forwarded bytes count towards the measured rate."""
        ok = self._decide(p)
        if ok and self._ctx:
            with self.lock: self.rate[self._ctx[0]][1 if self._ctx[1] else 0] += p.size
        return ok

    def _decide(self, p):
        self._ctx = None
        up = ipaddress.ip_address(p.src) in self.net
        cip = p.src if up else (p.dst if ipaddress.ip_address(p.dst) in self.net else None)
        if cip is None: self.seen["other"] += 1; return True
        self.seen["in_subnet"] += 1
        pol = self.policy; c = pol["clients"].get(cip, {}); key = c.get("key", cip)
        self._ctx = (key, up)
        if c.get("blocked"): return False
        q = c.get("quota")
        if q and self.usage[key] >= q: return False
        d = "u" if up else "d"; lim = c.get("ul" if up else "dl")
        if lim and not self._bucket(("c", cip, d), lim).take(p.size): return False
        cport, sip, sport = (p.sport, p.dst, p.dport) if up else (p.dport, p.src, p.sport)
        ok = self._inspect(p, up, cip, cport, sip, sport, key)
        if ok: self.usage[key] += p.size
        return ok

    def _inspect(self, p, up, cip, cport, sip, sport, key):
        pol, fk = self.policy, (cip, cport, sip, sport, p.proto)
        if p.proto == "udp" and up:
            if sport == 443 and pol["quic_block"]: return False      # force browsers from QUIC to TLS/TCP so SNI is visible
            if sport == 53:
                name = dns_qname(p.payload)
                if name and not match(name, pol["allow"]):
                    r = match(name, pol["domains"])
                    if r and pol["domains"][r][0] == "BLOCKED": self._event(key, name, pol["domains"][r][1], "BLOCKED"); return False
            return True
        if p.proto != "tcp": return True
        if up and sport == 853: return False                          # DNS-over-TLS
        f = self.flows.get(fk)
        if f is None and up and p.payload[:1] == b"\x16" and sport in (443, 8443):
            f = self.flows[fk] = {"buf": b"", "act": None, "n": 0, "t": time.time()}
        if f is None: return True
        f["t"] = time.time()
        if f["act"] == "block": return False
        if f["act"] == "throttle" and not self._bucket(("f",) + fk, self.throttle).take(p.size): return False
        if up and f["act"] is None and p.payload:
            f["buf"] += p.payload; f["n"] += 1
            st, name = tls_sni(f["buf"][:4096])
            if st == "found":
                f["act"] = "allow"
                if match(name, pol["allow"]): pass
                elif (r := match(name, pol["domains"])) or (r := match(name, DOH_HOSTS)):
                    act, rule = pol["domains"].get(r, ("BLOCKED", "DoH bypass protection"))
                    f["act"] = "block" if act == "BLOCKED" else "throttle"; self._event(key, name, rule, act)
                    return f["act"] != "block"
            elif st == "none" or f["n"] >= 4: f["act"] = "allow"
        if len(self.flows) > 20000: self.flows = {k: v for k, v in self.flows.items() if time.time() - v["t"] < 120}
        return True

    def run(self):
        import pydivert                                                   # Windows only
        with pydivert.WinDivert("ip and (tcp or udp)", layer=pydivert.Layer.NETWORK_FORWARD) as w:
            last = time.time()
            for pk in w:
                if self.stop: w.send(pk); break
                if self.dry and time.time() - last > 5:
                    last = time.time(); s = self.seen
                    print(f"[dry-run] packets from hotspot subnet: {s['in_subnet']} | other forwarded: {s['other']} | would drop: {self.would_drop}"
                          + ("  <-- none from the subnet: check --hotspot-subnet" if not s["in_subnet"] and s["other"] else ""))
                tcp = bool(pk.tcp)
                ok = self.decide(Pkt(pk.src_addr, pk.dst_addr, "tcp" if tcp else "udp", pk.src_port, pk.dst_port, bytes(pk.payload or b""), len(pk.raw)))
                if not ok: self.would_drop += 1
                if ok or self.dry: w.send(pk)
